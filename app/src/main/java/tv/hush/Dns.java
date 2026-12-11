package tv.hush;

import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/** A packet from the tunnel: IPv4 or IPv6, carrying a DNS query over UDP, or TCP to refuse. */
final class Packet {
    static final int TCP = 6, UDP = 17;
    private static final int FIN = 0x01, SYN = 0x02, RST = 0x04, ACK = 0x10;
    private static final AtomicInteger IP_ID = new AtomicInteger();

    int version, proto;              // 4 or 6; TCP or UDP
    byte[] srcIp, dstIp;             // 4 or 16 bytes
    int srcPort, dstPort;
    byte[] payload;                  // UDP payload
    private long tcpSeq, tcpAck;
    private int tcpFlags, tcpLen;

    static Packet parse(byte[] b, int n) {
        if (n < 20) return null;
        Packet p = new Packet();
        int off, end;
        p.version = (b[0] >> 4) & 0xF;
        if (p.version == 4) {
            int ihl = (b[0] & 0x0F) * 4, total = u16(b, 2);
            if (ihl < 20 || total < ihl || total > n) return null;
            if ((u16(b, 6) & 0x3FFF) != 0) return null; // fragments: DNS queries and SYNs never are
            p.proto = b[9] & 0xFF;
            p.srcIp = Arrays.copyOfRange(b, 12, 16);
            p.dstIp = Arrays.copyOfRange(b, 16, 20);
            off = ihl;
            end = total;
        } else if (p.version == 6) {
            if (n < 40 || 40 + u16(b, 4) > n) return null;
            p.proto = b[6] & 0xFF; // extension headers are not used by DNS or TCP handshakes
            p.srcIp = Arrays.copyOfRange(b, 8, 24);
            p.dstIp = Arrays.copyOfRange(b, 24, 40);
            off = 40;
            end = 40 + u16(b, 4);
        } else {
            return null;
        }
        if (p.proto == UDP) {
            if (end - off < 8) return null;
            int udpLen = u16(b, off + 4);
            if (udpLen < 8 || off + udpLen > end) return null;
            p.payload = Arrays.copyOfRange(b, off + 8, off + udpLen);
        } else if (p.proto == TCP) {
            if (end - off < 20) return null;
            int hdr = ((b[off + 12] >> 4) & 0xF) * 4;
            if (hdr < 20 || off + hdr > end) return null;
            p.tcpSeq = u32(b, off + 4);
            p.tcpAck = u32(b, off + 8);
            p.tcpFlags = b[off + 13] & 0xFF;
            p.tcpLen = end - off - hdr;
        } else {
            return null;
        }
        p.srcPort = u16(b, off);
        p.dstPort = u16(b, off + 2);
        return p;
    }

    /** Wraps a DNS answer in IP + UDP headers addressed back to the asker. */
    byte[] reply(byte[] dns) {
        int len = 8 + dns.length;
        byte[] o = header(UDP, len);
        int off = o.length - len;
        put16(o, off, dstPort);
        put16(o, off + 2, srcPort);
        put16(o, off + 4, len);
        System.arraycopy(dns, 0, o, off + 8, dns.length);
        int cs = checksum(o, off, len, pseudo(o, UDP, len));
        put16(o, off + 6, cs == 0 ? 0xFFFF : cs);
        return o;
    }

    /**
     * A TCP reset (RFC 793), so encrypted DNS and DNS over TCP fail at once and the app falls back
     * to a normal lookup instead of waiting for a timeout. Null for an incoming reset.
     */
    byte[] reset() {
        if (proto != TCP || (tcpFlags & RST) != 0) return null;
        byte[] o = header(TCP, 20);
        int off = o.length - 20;
        put16(o, off, dstPort);
        put16(o, off + 2, srcPort);
        if ((tcpFlags & ACK) != 0) {
            put32(o, off + 4, tcpAck);
            o[off + 13] = RST;
        } else {
            long seqLen = tcpLen + ((tcpFlags & SYN) != 0 ? 1 : 0) + ((tcpFlags & FIN) != 0 ? 1 : 0);
            put32(o, off + 8, (tcpSeq + seqLen) & 0xFFFFFFFFL);
            o[off + 13] = RST | ACK;
        }
        o[off + 12] = 0x50; // 20-byte header
        put16(o, off + 16, checksum(o, off, 20, pseudo(o, TCP, 20)));
        return o;
    }

    private byte[] header(int proto, int len) {
        byte[] o;
        if (version == 4) {
            o = new byte[20 + len];
            o[0] = 0x45;
            put16(o, 2, 20 + len);
            put16(o, 4, IP_ID.incrementAndGet() & 0xFFFF);
            put16(o, 6, 0x4000); // don't fragment
            o[8] = 64;
            o[9] = (byte) proto;
            System.arraycopy(dstIp, 0, o, 12, 4);
            System.arraycopy(srcIp, 0, o, 16, 4);
            put16(o, 10, checksum(o, 0, 20, 0));
        } else {
            o = new byte[40 + len];
            o[0] = 0x60;
            put16(o, 4, len);
            o[6] = (byte) proto;
            o[7] = 64;
            System.arraycopy(dstIp, 0, o, 8, 16);
            System.arraycopy(srcIp, 0, o, 24, 16);
        }
        return o;
    }

    /** Sum of the pseudo-header both IPv4 and IPv6 put in front of TCP and UDP checksums. */
    long pseudo(byte[] o, int proto, int len) {
        long sum = proto + len;
        int from = version == 4 ? 12 : 8, to = version == 4 ? 20 : 40;
        for (int k = from; k < to; k += 2) sum += u16(o, k);
        return sum;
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

    static long u32(byte[] b, int i) {
        return ((long) u16(b, i) << 16) | u16(b, i + 2);
    }

    static void put16(byte[] b, int i, int v) {
        b[i] = (byte) (v >> 8);
        b[i + 1] = (byte) v;
    }

    static void put32(byte[] b, int i, long v) {
        put16(b, i, (int) (v >> 16));
        put16(b, i + 2, (int) v);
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
