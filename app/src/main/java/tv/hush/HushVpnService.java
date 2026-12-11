package tv.hush;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.PrintWriter;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * A "VPN" that only captures DNS. The tunnel routes one address, the fake DNS server below, so
 * every other packet goes straight out over Wi-Fi as before. Lookups are checked against the
 * filter; blocked names get 0.0.0.0, the rest are answered by {@link Resolver}.
 */
public class HushVpnService extends VpnService {
    static final String TAG = "Hush";
    static final String ACTION_START = "tv.hush.START";
    static final String ACTION_STOP = "tv.hush.STOP";
    static final String ACTION_RESTART = "tv.hush.RESTART";
    private static final String TUN_ADDR = "10.111.222.1";
    private static final String DNS_ADDR = "10.111.222.2";
    private static final String TUN_ADDR6 = "fd68:7573:6800::1";

    /**
     * Public DNS servers that apps and TV firmware hard-code to get around the system resolver
     * (Prime Video, for one, falls back to Google and Cloudflare). Their traffic is routed into the
     * tunnel: lookups are filtered like any other, and encrypted DNS to them is refused.
     */
    static final String[] PUBLIC_DNS = {
            "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",           // Google
            "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3",               // Cloudflare
            "2606:4700:4700::1111", "2606:4700:4700::1001",
            "9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11",          // Quad9
            "2620:fe::fe", "2620:fe::9",
            "208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53",        // OpenDNS
            "94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",        // AdGuard
            "4.2.2.1", "4.2.2.2",                                                            // Level3
            "114.114.114.114", "223.5.5.5", "223.6.6.6", "119.29.29.29",                    // common in TV firmware
    };
    private static final int NOTIFICATION_ID = 1;

    private static volatile HushVpnService instance;

    private final Object writeLock = new Object();
    private volatile boolean running;
    private volatile ParcelFileDescriptor tun;
    private Thread reader;
    private ThreadPoolExecutor pool;
    private ScheduledExecutorService sched;
    private Resolver resolver;
    private ConnectivityManager cm;

    static boolean isRunning() {
        HushVpnService s = instance;
        return s != null && s.running;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        cm = getSystemService(ConnectivityManager.class);
        resolver = new Resolver(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            Prefs.setWantRunning(this, false);
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_RESTART.equals(action) && running) shutdown(); // settings that change routes
        // ACTION_START from the app, "android.net.VpnService" from always-on VPN, or a sticky restart.
        goForeground();
        if (!running) startTunnel();
        return START_STICKY;
    }

    private synchronized void startTunnel() {
        if (running) return;
        FilterStore.ensureLoaded(this);
        Builder b = new Builder()
                .setSession("Hush ad blocker")
                .addAddress(TUN_ADDR, 32)
                .addDnsServer(DNS_ADDR)
                .addRoute(DNS_ADDR, 32)          // only DNS enters the tunnel
                .allowFamily(OsConstants.AF_INET6) // IPv6 keeps flowing normally
                .setMtu(4096)                     // the tunnel fd is non-blocking by default
                .setMetered(false)                // otherwise apps think Wi-Fi is metered
                .setConfigureIntent(PendingIntent.getActivity(this, 0,
                        new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE));
        if (Prefs.bypassProtection(this) && !strictPrivateDns()) {
            b.addAddress(TUN_ADDR6, 128);
            for (String ip : PUBLIC_DNS) b.addRoute(ip, ip.indexOf(':') >= 0 ? 128 : 32);
        }
        try {
            b.addDisallowedApplication(getPackageName()); // our own DoH and list downloads go direct
        } catch (PackageManager.NameNotFoundException ignored) {
        }
        try {
            tun = b.establish();
        } catch (RuntimeException e) {
            Log.e(TAG, "establish failed", e);
            tun = null;
        }
        if (tun == null) {
            Log.w(TAG, "VPN permission missing; open Hush and press Start");
            stopSelf();
            return;
        }
        Prefs.setWantRunning(this, true);
        pool = new ThreadPoolExecutor(8, 8, 30, TimeUnit.SECONDS, new LinkedBlockingQueue<>(1024),
                new ThreadPoolExecutor.DiscardOldestPolicy());
        pool.allowCoreThreadTimeOut(true);
        running = true;
        reader = new Thread(this::readLoop, "hush-tun");
        reader.start();
        sched = Executors.newSingleThreadScheduledExecutor();
        sched.scheduleWithFixedDelay(this::periodic, 20, 60, TimeUnit.SECONDS);
        Log.i(TAG, "tunnel up");
    }

    private void periodic() {
        try {
            QueryLog.persist(this);
            ListManager.maybeAutoUpdate(this);
            getSystemService(NotificationManager.class).notify(NOTIFICATION_ID, notification());
        } catch (Throwable t) {
            Log.w(TAG, "periodic task failed", t);
        }
    }

    private void readLoop() {
        ParcelFileDescriptor t = tun;
        if (t == null) return;
        FileDescriptor fd = t.getFileDescriptor();
        StructPollfd pfd = new StructPollfd();
        pfd.fd = fd;
        pfd.events = (short) OsConstants.POLLIN;
        StructPollfd[] fds = {pfd};
        byte[] buf = new byte[32767];
        while (running) {
            try {
                pfd.revents = 0;
                if (Os.poll(fds, 1000) <= 0) continue; // wakes every second to notice a stop
                if ((pfd.revents & (OsConstants.POLLERR | OsConstants.POLLHUP | OsConstants.POLLNVAL)) != 0) break;
                int n = Os.read(fd, buf, 0, buf.length);
                if (n <= 0) continue;
                Packet p = Packet.parse(buf, n);
                if (p == null) continue;
                if (p.proto == Packet.TCP) {             // encrypted DNS or DNS over TCP: refuse at once
                    byte[] rst = p.reset();
                    if (rst != null) write(rst);
                    continue;
                }
                if (p.dstPort != 53) continue;           // e.g. DNS over QUIC: dropped, apps fall back
                pool.execute(() -> handle(p));
            } catch (ErrnoException e) {
                if (e.errno == OsConstants.EINTR || e.errno == OsConstants.EAGAIN) continue;
                Log.w(TAG, "tunnel read failed", e);
                break;
            } catch (InterruptedIOException e) {
                // retry
            } catch (RejectedExecutionException e) {
                break;
            }
        }
    }

    private void handle(Packet p) {
        Dns.Query q = Dns.parse(p.payload);
        if (q == null) return;
        long t0 = SystemClock.elapsedRealtime();
        int uid = ownerUid(p); // before answering, while the asker's socket still exists
        int verdict = Prefs.filtering(this) ? FilterStore.current.check(q.name) : Filter.ALLOWED;
        byte[] answer;
        if (Filter.isBlocked(verdict)) {
            answer = Dns.blocked(p.payload, q);
        } else {
            byte[] r = resolver.resolve(this, q, p.payload);
            answer = r == null ? Dns.servfail(p.payload, q) : Dns.fit(r, q);
        }
        write(p.reply(answer));
        QueryLog.add(new QueryLog.Entry(System.currentTimeMillis(), AppNames.label(this, uid), q.name,
                via(p), q.qtype, verdict, (int) (SystemClock.elapsedRealtime() - t0)));
    }

    /**
     * With Private DNS set to a provider, Android itself talks encrypted DNS to a public server;
     * refusing that would cut every lookup, so bypass protection stands aside.
     */
    @SuppressWarnings("deprecation")
    private boolean strictPrivateDns() {
        try {
            for (android.net.Network n : cm.getAllNetworks()) {
                android.net.LinkProperties lp = cm.getLinkProperties(n);
                if (lp != null && lp.getPrivateDnsServerName() != null) return true;
            }
        } catch (RuntimeException ignored) {
        }
        return false;
    }

    /** The public DNS server a lookup was aimed at, or null if it came the normal way. */
    private static String via(Packet p) {
        if (p.version == 4 && (p.dstIp[0] & 0xFF) == 10) return null;
        try {
            return InetAddress.getByAddress(p.dstIp).getHostAddress();
        } catch (IOException e) {
            return null;
        }
    }

    private int ownerUid(Packet p) {
        try {
            return cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP,
                    new InetSocketAddress(InetAddress.getByAddress(p.srcIp), p.srcPort),
                    new InetSocketAddress(InetAddress.getByAddress(p.dstIp), p.dstPort));
        } catch (Exception e) {
            return -1;
        }
    }

    private void write(byte[] pkt) {
        ParcelFileDescriptor t = tun;
        if (t == null || !running) return;
        synchronized (writeLock) {
            try {
                Os.write(t.getFileDescriptor(), pkt, 0, pkt.length);
            } catch (ErrnoException | InterruptedIOException e) {
                // Tunnel busy or closing: the asker simply retries.
            }
        }
    }

    private synchronized void shutdown() {
        boolean wasRunning = running;
        running = false;
        if (reader != null) {
            try {
                reader.join(2000);
            } catch (InterruptedException ignored) {
            }
            reader = null;
        }
        if (pool != null) pool.shutdownNow();
        if (sched != null) sched.shutdownNow();
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException ignored) {
            }
            tun = null;
        }
        if (wasRunning) QueryLog.persist(this);
        stopForeground(STOP_FOREGROUND_REMOVE);
    }

    /**
     * The live log as text, oldest first, for troubleshooting from a computer:
     * adb shell dumpsys activity service tv.hush.blocker/tv.hush.HushVpnService [app or domain filter]
     */
    @Override
    protected void dump(FileDescriptor fd, PrintWriter pw, String[] args) {
        // Rule commands (adb only: dumpsys needs the DUMP permission): block|allow|remove <domain>...
        if (args != null && args.length > 1 && args[0].matches("block|allow|remove")) {
            for (int i = 1; i < args.length; i++) {
                String d = Domains.normalize(args[i]);
                if (d == null) { pw.println("not a domain: " + args[i]); continue; }
                if (args[0].equals("block")) Rules.block(this, d);
                else if (args[0].equals("allow")) Rules.allow(this, d);
                else Rules.remove(this, d);
                pw.println(args[0] + " " + d);
            }
            return;
        }
        String f = args != null && args.length > 0 ? args[args.length - 1].toLowerCase(Locale.ROOT) : "";
        SimpleDateFormat t = new SimpleDateFormat("HH:mm:ss", Locale.US);
        List<QueryLog.Entry> l = QueryLog.snapshot(false, 1000);
        for (int i = l.size() - 1; i >= 0; i--) {
            QueryLog.Entry e = l.get(i);
            if (!f.isEmpty() && !e.app.toLowerCase(Locale.ROOT).contains(f) && !e.domain.contains(f)) continue;
            pw.println(t.format(new Date(e.time)) + (Filter.isBlocked(e.verdict) ? "  BLOCK  " : "  allow  ")
                    + String.format(Locale.US, "%-5s", Dns.typeName(e.qtype)) + e.domain + "  [" + e.app + "]"
                    + (e.via == null ? "" : "  (caught, sent to " + e.via + ")"));
        }
    }

    @Override
    public void onRevoke() {
        // Another VPN took over, or the permission was withdrawn.
        Prefs.setWantRunning(this, false);
        shutdown();
        stopSelf();
    }

    @Override
    public void onDestroy() {
        shutdown();
        instance = null;
        super.onDestroy();
    }

    private void goForeground() {
        try {
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIFICATION_ID, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(NOTIFICATION_ID, notification());
            }
        } catch (RuntimeException e) {
            // Not allowed right now (started from the background). The system's VPN binding
            // keeps us alive anyway; the notification is only a courtesy.
            Log.w(TAG, "startForeground refused", e);
        }
    }

    private Notification notification() {
        getSystemService(NotificationManager.class).createNotificationChannel(
                new NotificationChannel("hush", "Protection", NotificationManager.IMPORTANCE_LOW));
        return new Notification.Builder(this, "hush")
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle("Hush is blocking ads and trackers")
                .setContentText(Ui.num(QueryLog.sessionBlocked()) + " lookups blocked since start")
                .setContentIntent(PendingIntent.getActivity(this, 0,
                        new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE))
                .setOngoing(true)
                .build();
    }

    static void start(Context c) {
        c.startService(new Intent(c, HushVpnService.class).setAction(ACTION_START));
    }

    /** Rebuilds the tunnel, if it is up, so changed settings take effect. */
    static void restart(Context c) {
        if (isRunning()) c.startService(new Intent(c, HushVpnService.class).setAction(ACTION_RESTART));
    }

    /** Starts protection after a reboot or an app update, if it was on and permission is granted. */
    public static class BootReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context c, Intent i) {
            if (!Prefs.wantRunning(c) || VpnService.prepare(c) != null) return;
            try {
                start(c);
            } catch (RuntimeException e) {
                Log.w(TAG, "could not start after boot", e);
            }
        }
    }
}
