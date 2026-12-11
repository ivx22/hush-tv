package tv.hush;

import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/** A DNS query as it arrived on the tunnel: IPv4 + UDP around a DNS message. */
final class Packet {
    private static final AtomicInteger IP_ID = new AtomicInteger();

    final byte[] srcIp = new byte[4], dstIp = new byte[4];
    int srcPort, dstPort;
    byte[] payload;

    static Packet parse(byte[] b, int n) {
        if (n < 28 || ((b[0] >> 4) & 0xF) != 4) return null;
        int ihl = (b[0] & 0x0F) * 4;
        if (ihl < 20 || n < ihl + 8) return null;
        if ((b[9] & 0xFF) != 17) return null; // UDP only
        int total = u16(b, 2);
        if (total < ihl + 8 || total > n) return null;
        if ((u16(b, 6) & 0x3FFF) != 0) return null; // fragments: DNS queries never are
        Packet p = new Packet();
        System.arraycopy(b, 12, p.srcIp, 0, 4);
        System.arraycopy(b, 16, p.dstIp, 0, 4);
        p.srcPort = u16(b, ihl);
        p.dstPort = u16(b, ihl + 2);
        int udpLen = u16(b, ihl + 4);
        if (udpLen < 8 || ihl + udpLen > total) return null;
        p.payload = Arrays.copyOfRange(b, ihl + 8, ihl + udpLen);
        return p;
    }

    /** Wraps a DNS answer in IPv4 + UDP headers addressed back to the asker. */
    byte[] reply(byte[] dns) {
        int udpLen = 8 + dns.length, total = 20 + udpLen;
        byte[] o = new byte[total];
        o[0] = 0x45;
        put16(o, 2, total);
        put16(o, 4, IP_ID.incrementAndGet() & 0xFFFF);
        put16(o, 6, 0x4000); // don't fragment
        o[8] = 64;
        o[9] = 17;
        System.arraycopy(dstIp, 0, o, 12, 4);
        System.arraycopy(srcIp, 0, o, 16, 4);
        put16(o, 10, checksum(o, 0, 20, 0));
        put16(o, 20, dstPort);
        put16(o, 22, srcPort);
        put16(o, 24, udpLen);
        System.arraycopy(dns, 0, o, 28, dns.length);
        long pseudo = 17 + udpLen;
        for (int k = 12; k < 20; k += 2) pseudo += u16(o, k);
        int cs = checksum(o, 20, udpLen, pseudo);
        put16(o, 26, cs == 0 ? 0xFFFF : cs);
        return o;
    }

    static int checksum(byte[] b, int off, int len, long initial) {
        long sum = initial;
        int i = off;
        for (; len > 1; len -= 2, i += 2) sum += ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
        if (len == 1) sum += (b[i] & 0xFF) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (int) (~sum & 0xFFFF);
    }

    static int u16(byte[] b, int i) {
        return ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
    }

    static void put16(byte[] b, int i, int v) {
        b[i] = (byte) (v >> 8);
        b[i + 1] = (byte) v;
    }
}

/** Just enough DNS to read a question and write a blocked or failed answer. */
final class Dns {
    static final class Query {
        String name;
        int qtype;
        int qEnd;        // offset just after the question section
        int udpSize;     // what the asker can receive over UDP
        boolean rd;
    }

    private Dns() {}

    static Query parse(byte[] m) {
        if (m.length < 17) return null;
        int flags = Packet.u16(m, 2);
        if ((flags & 0x8000) != 0 || ((flags >> 11) & 0xF) != 0) return null; // standard query only
        if (Packet.u16(m, 4) != 1) return null;
        StringBuilder sb = new StringBuilder();
        int i = 12;
        while (true) {
            if (i >= m.length) return null;
            int len = m[i++] & 0xFF;
            if (len == 0) break;
            if ((len & 0xC0) != 0 || i + len > m.length) return null;
            if (sb.length() > 0) sb.append('.');
            for (int k = 0; k < len; k++) {
                char c = (char) (m[i + k] & 0xFF);
                if (c >= 'A' && c <= 'Z') c += 32;
                sb.append(c);
            }
            i += len;
            if (sb.length() > 253) return null;
        }
        if (i + 4 > m.length) return null;
        Query q = new Query();
        q.name = sb.toString();
        q.qtype = Packet.u16(m, i);
        q.rd = (flags & 0x0100) != 0;
        q.qEnd = i + 4;
        q.udpSize = 512;
        int ar = Packet.u16(m, 10), e = q.qEnd;
        // EDNS(0): an OPT record (root name, type 41) whose class is the asker's UDP buffer size.
        if (ar > 0 && e + 5 <= m.length && m[e] == 0 && Packet.u16(m, e + 1) == 41) {
            q.udpSize = Math.max(512, Packet.u16(m, e + 3));
        }
        return q;
    }

    /** A "this name points nowhere" answer: 0.0.0.0 / :: for addresses, empty for other types. */
    static byte[] blocked(byte[] query, Query q) {
        int rdlen = q.qtype == 1 ? 4 : q.qtype == 28 ? 16 : 0;
        int ans = rdlen > 0 ? 12 + rdlen : 0;
        byte[] r = new byte[q.qEnd + ans];
        System.arraycopy(query, 0, r, 0, q.qEnd);
        Packet.put16(r, 2, 0x8000 | (q.rd ? 0x0100 : 0) | 0x0080);
        Packet.put16(r, 4, 1);
        Packet.put16(r, 6, ans > 0 ? 1 : 0);
        Packet.put16(r, 8, 0);
        Packet.put16(r, 10, 0);
        if (ans > 0) {
            int o = q.qEnd;
            Packet.put16(r, o, 0xC00C);      // name: pointer to the question
            Packet.put16(r, o + 2, q.qtype);
            Packet.put16(r, o + 4, 1);       // class IN
            r[o + 9] = 60;                   // TTL 60 s, so an "Allow" takes effect quickly
            Packet.put16(r, o + 10, rdlen);  // address bytes stay zero
        }
        return r;
    }

    static byte[] servfail(byte[] query, Query q) {
        byte[] r = Arrays.copyOf(query, q.qEnd);
        Packet.put16(r, 2, 0x8000 | (q.rd ? 0x0100 : 0) | 0x0080 | 2);
        Packet.put16(r, 6, 0);
        Packet.put16(r, 8, 0);
        Packet.put16(r, 10, 0);
        return r;
    }

    /** If the answer is bigger than the asker accepts over UDP, send the truncated form (TC bit). */
    static byte[] fit(byte[] resp, Query q) {
        if (resp.length <= q.udpSize) return resp;
        byte[] r = Arrays.copyOf(resp, Math.min(resp.length, q.qEnd));
        Packet.put16(r, 2, Packet.u16(r, 2) | 0x0200);
        Packet.put16(r, 6, 0);
        Packet.put16(r, 8, 0);
        Packet.put16(r, 10, 0);
        return r;
    }

    static String typeName(int t) {
        switch (t) {
            case 1: return "A";
            case 28: return "AAAA";
            case 65: return "HTTPS";
            case 64: return "SVCB";
            case 5: return "CNAME";
            case 12: return "PTR";
            case 16: return "TXT";
            case 33: return "SRV";
            case 15: return "MX";
            default: return "TYPE" + t;
        }
    }
}
