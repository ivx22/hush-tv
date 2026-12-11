package tv.hush;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Answers allowed lookups. Order: encrypted DoH to the chosen provider, then plain DNS to the
 * same provider, then the router's own DNS. The last step means a dead provider can slow the
 * TV down but never take it offline.
 */
final class Resolver {
    private final VpnService vpn;
    private final ConnectivityManager cm;
    private final AtomicInteger dohFailures = new AtomicInteger();
    private volatile long dohPausedUntil;
    private volatile List<InetAddress> routerDns = Collections.emptyList();
    private volatile long routerDnsAt;

    Resolver(VpnService vpn) {
        this.vpn = vpn;
        this.cm = vpn.getSystemService(ConnectivityManager.class);
    }

    byte[] resolve(Context c, Dns.Query q, byte[] query) {
        if (isLocalName(q.name)) {
            byte[] r = viaRouter(query);
            if (r != null) return r;
        }
        Upstream u = Upstream.byId(Prefs.upstream(c));
        if (System.currentTimeMillis() >= dohPausedUntil) {
            byte[] r = doh(u.url, query);
            if (r != null) {
                dohFailures.set(0);
                return r;
            }
            // After three failures in a row, skip DoH for a minute instead of waiting on it every time.
            if (dohFailures.incrementAndGet() >= 3) {
                dohPausedUntil = System.currentTimeMillis() + 60_000;
                dohFailures.set(0);
            }
        }
        try {
            byte[] r = udp(InetAddress.getByName(u.ip), query);
            if (r != null) return r;
        } catch (IOException ignored) {
        }
        return viaRouter(query);
    }

    /** Names only the home network knows (printer.lan, reverse lookups) go to the router. */
    private static boolean isLocalName(String n) {
        return n.indexOf('.') < 0 || n.endsWith(".lan") || n.endsWith(".local") || n.endsWith(".home")
                || n.endsWith(".internal") || n.endsWith(".arpa");
    }

    private byte[] doh(String url, byte[] query) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(3000);
            c.setReadTimeout(4000);
            c.setRequestMethod("POST");
            c.setDoOutput(true);
            c.setUseCaches(false);
            c.setRequestProperty("Content-Type", "application/dns-message");
            c.setRequestProperty("Accept", "application/dns-message");
            c.setFixedLengthStreamingMode(query.length);
            try (OutputStream o = c.getOutputStream()) {
                o.write(query);
            }
            if (c.getResponseCode() != 200) {
                c.disconnect();
                return null;
            }
            byte[] r;
            try (InputStream in = c.getInputStream()) {
                r = readAll(in);
            }
            // Leave the connection open: HttpURLConnection reuses it for the next lookup.
            return r.length >= 12 && Packet.u16(r, 0) == Packet.u16(query, 0) ? r : null;
        } catch (IOException | RuntimeException e) {
            if (c != null) c.disconnect();
            return null;
        }
    }

    private byte[] udp(InetAddress server, byte[] query) {
        try (DatagramSocket s = new DatagramSocket()) {
            vpn.protect(s);
            s.setSoTimeout(2500);
            s.send(new DatagramPacket(query, query.length, server, 53));
            byte[] buf = new byte[4096];
            DatagramPacket p = new DatagramPacket(buf, buf.length);
            s.receive(p);
            if (p.getLength() < 12 || Packet.u16(buf, 0) != Packet.u16(query, 0)) return null;
            return Arrays.copyOf(buf, p.getLength());
        } catch (IOException e) {
            return null;
        }
    }

    private byte[] viaRouter(byte[] query) {
        for (InetAddress dns : routerDns()) {
            byte[] r = udp(dns, query);
            if (r != null) return r;
        }
        return null;
    }

    /** DNS servers of the real network (Wi-Fi / Ethernet) underneath the VPN. */
    private List<InetAddress> routerDns() {
        long now = System.currentTimeMillis();
        if (now - routerDnsAt < 60_000 && !routerDns.isEmpty()) return routerDns;
        List<InetAddress> out = new ArrayList<>();
        try {
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                        || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue;
                LinkProperties lp = cm.getLinkProperties(n);
                if (lp != null) out.addAll(lp.getDnsServers());
            }
        } catch (RuntimeException ignored) {
        }
        routerDns = out;
        routerDnsAt = now;
        return out;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream(512);
        byte[] b = new byte[2048];
        int n;
        while ((n = in.read(b)) > 0) {
            o.write(b, 0, n);
            if (o.size() > 65535) throw new IOException("answer too large");
        }
        return o.toByteArray();
    }
}
