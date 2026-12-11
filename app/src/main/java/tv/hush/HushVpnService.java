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
import java.net.InetAddress;
import java.net.InetSocketAddress;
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
    private static final String TUN_ADDR = "10.111.222.1";
    private static final String DNS_ADDR = "10.111.222.2";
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
                if (p == null || p.dstPort != 53) continue; // e.g. DNS-over-TLS probes: ignored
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
                q.qtype, verdict, (int) (SystemClock.elapsedRealtime() - t0)));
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
