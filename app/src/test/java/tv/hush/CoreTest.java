package tv.hush;

import static org.junit.Assert.*;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;

import org.junit.Test;

public class CoreTest {
    private static String[] out = new String[1];

    private static String rule(String line) {
        out[0] = null;
        int t = Domains.parseRule(line, out);
        return t == Domains.NONE ? "none" : (t == Domains.BLOCK ? "block " : "allow ") + out[0];
    }

    @Test public void parsesEveryListFormat() {
        assertEquals("block ads.example.com", rule("0.0.0.0 ads.example.com"));
        assertEquals("block 30ads.com", rule("127.0.0.1 30ads.com"));
        assertEquals("block tracker.example.com", rule("tracker.example.com"));
        assertEquals("block tracker.example.com", rule("Tracker.Example.com.  # comment"));
        assertEquals("block tracker.com", rule("*.tracker.com"));
        assertEquals("block ads.example.com", rule("||ads.example.com^"));
        assertEquals("block ads.example.com", rule("||ads.example.com^$important"));
        assertEquals("allow ok.example.com", rule("@@||ok.example.com^|"));
        assertEquals("none", rule("||facebook.com^$third-party"));   // would over-block at DNS level
        assertEquals("none", rule("||example.com/ads/*"));
        assertEquals("none", rule("||ad*.example.com^"));
        assertEquals("none", rule("example.com##.banner"));
        assertEquals("none", rule("! Title: list"));
        assertEquals("none", rule("# comment"));
        assertEquals("none", rule("[Adblock Plus]"));
        assertEquals("none", rule("127.0.0.1 localhost"));
        assertEquals("none", rule("0.0.0.0 0.0.0.0"));
        assertEquals("none", rule("1.2.3.4"));
        assertEquals("none", rule("::1 ip6-localhost"));
        assertEquals("none", rule(""));
    }

    @Test public void matchesSubdomainsButNotLookalikes() {
        Filter f = new Filter(DomainSet.of(Arrays.asList("doubleclick.net", "ads.example.com")),
                DomainSet.of(Collections.singletonList("ok.doubleclick.net")),
                new HashSet<>(), new HashSet<>());
        assertEquals(Filter.BLOCKED_LIST, f.check("doubleclick.net"));
        assertEquals(Filter.BLOCKED_LIST, f.check("stats.g.doubleclick.net"));
        assertEquals(Filter.ALLOWED, f.check("notdoubleclick.net"));
        assertEquals(Filter.ALLOWED, f.check("ok.doubleclick.net"));          // list exception
        assertEquals(Filter.BLOCKED_LIST, f.check("x.ads.example.com"));
        assertEquals(Filter.ALLOWED, f.check("example.com"));
        assertEquals(Filter.ALLOWED, f.check("net"));
        assertEquals(Filter.ALLOWED_RULE, f.check("connectivitycheck.gstatic.com"));

        Filter mine = f.withRules(new HashSet<>(Collections.singletonList("youtube.com")),
                new HashSet<>(Collections.singletonList("doubleclick.net")));
        assertEquals(Filter.ALLOWED_RULE, mine.check("ad.doubleclick.net"));  // my allow beats lists
        assertEquals(Filter.BLOCKED_RULE, mine.check("m.youtube.com"));
    }

    private static byte[] query(String name, int qtype, boolean edns) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(0x12); o.write(0x34); o.write(0x01); o.write(0x00);      // id, RD
        o.write(0); o.write(1); o.write(0); o.write(0); o.write(0); o.write(0); o.write(0); o.write(edns ? 1 : 0);
        for (String l : name.split("\\.")) { o.write(l.length()); o.write(l.getBytes(), 0, l.length()); }
        o.write(0); o.write(qtype >> 8); o.write(qtype); o.write(0); o.write(1);
        if (edns) { o.write(0); o.write(0); o.write(41); o.write(0x04); o.write(0xD0); o.write(new byte[6], 0, 6); }
        return o.toByteArray();
    }

    @Test public void answersBlockedLookups() {
        byte[] q = query("Ads.Example.com", 1, true);
        Dns.Query p = Dns.parse(q);
        assertNotNull(p);
        assertEquals("ads.example.com", p.name);
        assertEquals(1, p.qtype);
        assertEquals(1232, p.udpSize);
        byte[] r = Dns.blocked(q, p);
        assertEquals(0x1234, Packet.u16(r, 0));
        assertEquals(0x8180, Packet.u16(r, 2));          // response, RD, RA, NOERROR
        assertEquals(1, Packet.u16(r, 6));               // one answer
        assertEquals(4, Packet.u16(r, r.length - 6));    // rdlength
        assertArrayEquals(new byte[4], Arrays.copyOfRange(r, r.length - 4, r.length)); // 0.0.0.0

        byte[] q6 = query("ads.example.com", 28, false);
        byte[] r6 = Dns.blocked(q6, Dns.parse(q6));
        assertEquals(16, Packet.u16(r6, r6.length - 18));
        byte[] qh = query("ads.example.com", 65, false);
        assertEquals(0, Packet.u16(Dns.blocked(qh, Dns.parse(qh)), 6)); // HTTPS: empty answer
    }

    @Test public void truncatesOversizedAnswers() {
        byte[] q = query("big.example.com", 16, false);
        Dns.Query p = Dns.parse(q);
        byte[] big = Arrays.copyOf(q, 900);
        Packet.put16(big, 2, 0x8180);
        byte[] t = Dns.fit(big, p);
        assertEquals(p.qEnd, t.length);
        assertTrue((Packet.u16(t, 2) & 0x0200) != 0);
    }

    @Test public void buildsValidIpUdpPackets() {
        byte[] dns = query("example.com", 1, false);
        byte[] ip = new byte[28 + dns.length];
        ip[0] = 0x45; Packet.put16(ip, 2, ip.length); ip[8] = 64; ip[9] = 17;
        byte[] src = {10, 111, (byte) 222, 1}, dst = {10, 111, (byte) 222, 2};
        System.arraycopy(src, 0, ip, 12, 4); System.arraycopy(dst, 0, ip, 16, 4);
        Packet.put16(ip, 20, 40000); Packet.put16(ip, 22, 53); Packet.put16(ip, 24, 8 + dns.length);
        System.arraycopy(dns, 0, ip, 28, dns.length);

        Packet p = Packet.parse(ip, ip.length);
        assertNotNull(p);
        assertEquals(53, p.dstPort);
        assertArrayEquals(dns, p.payload);

        byte[] r = p.reply(new byte[]{1, 2, 3, 4, 5});
        assertEquals(0, Packet.checksum(r, 0, 20, 0));                       // IPv4 header checksum
        long pseudo = 17 + (r.length - 20);
        for (int k = 12; k < 20; k += 2) pseudo += Packet.u16(r, k);
        assertEquals(0, Packet.checksum(r, 20, r.length - 20, pseudo));      // UDP checksum
        assertArrayEquals(dst, Arrays.copyOfRange(r, 12, 16));                // swapped addresses
        assertEquals(53, Packet.u16(r, 20));
        assertEquals(40000, Packet.u16(r, 22));
        assertNull(Packet.parse(new byte[10], 10));
    }

    @Test public void parentDomains() {
        assertEquals("example.com", Domains.parent("a.b.example.com"));
        assertEquals("example.co.uk", Domains.parent("ads.example.co.uk"));
        assertEquals("example.co.in", Domains.parent("x.example.co.in"));
        assertEquals("example.com", Domains.parent("example.com"));
    }

    /** A DNS query sent straight to Google over IPv6 is answered from Google's address. */
    @Test public void answersIpv6Queries() throws Exception {
        byte[] dns = query("example.com", 28, false);
        byte[] ip = new byte[48 + dns.length];
        ip[0] = 0x60; Packet.put16(ip, 4, 8 + dns.length); ip[6] = 17; ip[7] = 64;
        byte[] src = java.net.InetAddress.getByName("fd68:7573:6800::1").getAddress();
        byte[] dst = java.net.InetAddress.getByName("2001:4860:4860::8888").getAddress();
        System.arraycopy(src, 0, ip, 8, 16); System.arraycopy(dst, 0, ip, 24, 16);
        Packet.put16(ip, 40, 40001); Packet.put16(ip, 42, 53); Packet.put16(ip, 44, 8 + dns.length);
        System.arraycopy(dns, 0, ip, 48, dns.length);

        Packet p = Packet.parse(ip, ip.length);
        assertNotNull(p);
        assertEquals(6, p.version);
        assertArrayEquals(dns, p.payload);

        byte[] r = p.reply(new byte[]{9, 8, 7});
        assertEquals(6, (r[0] >> 4) & 0xF);
        assertEquals(11, Packet.u16(r, 4));                                   // payload length
        assertArrayEquals(dst, Arrays.copyOfRange(r, 8, 24));                 // from Google's address
        assertArrayEquals(src, Arrays.copyOfRange(r, 24, 40));
        assertEquals(0, Packet.checksum(r, 40, 11, p.pseudo(r, 17, 11)));    // UDP checksum
    }

    /** Encrypted DNS to a public server is refused with a reset the kernel accepts. */
    @Test public void refusesTcpWithValidResets() throws Exception {
        // IPv4 SYN from port 41000 to 1.1.1.1:443, seq 1000
        byte[] syn = new byte[40];
        syn[0] = 0x45; Packet.put16(syn, 2, 40); syn[8] = 64; syn[9] = 6;
        byte[] a = {10, 111, (byte) 222, 1}, b = {1, 1, 1, 1};
        System.arraycopy(a, 0, syn, 12, 4); System.arraycopy(b, 0, syn, 16, 4);
        Packet.put16(syn, 20, 41000); Packet.put16(syn, 22, 443); Packet.put32(syn, 24, 1000);
        syn[32] = 0x50; syn[33] = 0x02;

        Packet p = Packet.parse(syn, syn.length);
        assertEquals(Packet.TCP, p.proto);
        byte[] r = p.reset();
        assertEquals(0, Packet.checksum(r, 0, 20, 0));                        // IPv4 header
        assertEquals(0, Packet.checksum(r, 20, 20, p.pseudo(r, 6, 20)));      // TCP checksum
        assertEquals(443, Packet.u16(r, 20));
        assertEquals(41000, Packet.u16(r, 22));
        assertEquals(0, Packet.u32(r, 24));                                   // seq 0
        assertEquals(1001, Packet.u32(r, 28));                                // acks the SYN
        assertEquals(0x14, r[33]);                                            // RST + ACK

        // IPv6 segment carrying ACK: the reset takes its sequence number from that ACK
        byte[] seg = new byte[60];
        seg[0] = 0x60; Packet.put16(seg, 4, 20); seg[6] = 6; seg[7] = 64;
        System.arraycopy(java.net.InetAddress.getByName("fd68:7573:6800::1").getAddress(), 0, seg, 8, 16);
        System.arraycopy(java.net.InetAddress.getByName("2606:4700:4700::1111").getAddress(), 0, seg, 24, 16);
        Packet.put16(seg, 40, 41001); Packet.put16(seg, 42, 853);
        Packet.put32(seg, 44, 5000); Packet.put32(seg, 48, 0xFFFFFFF0L);
        seg[52] = 0x50; seg[53] = 0x10;
        Packet q = Packet.parse(seg, seg.length);
        byte[] r6 = q.reset();
        assertEquals(0, Packet.checksum(r6, 40, 20, q.pseudo(r6, 6, 20)));
        assertEquals(0xFFFFFFF0L, Packet.u32(r6, 44));
        assertEquals(0x04, r6[53]);                                           // RST only

        seg[53] = 0x04;                                                       // never answer a reset
        assertNull(Packet.parse(seg, seg.length).reset());
    }
}
