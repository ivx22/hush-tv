package tv.hush;

import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collection;

/**
 * A set of domains stored as sorted 64-bit hashes: about 8 bytes per domain, so a 300k-domain
 * filter takes ~2.4 MB instead of the ~30 MB a HashSet of strings would on a 2 GB TV.
 */
final class DomainSet {
    static final DomainSet EMPTY = new DomainSet(new long[0]);

    private final long[] h;

    DomainSet(long[] sortedUnique) {
        h = sortedUnique;
    }

    int size() {
        return h.length;
    }

    long[] raw() {
        return h;
    }

    boolean contains(long v) {
        return h.length > 0 && Arrays.binarySearch(h, v) >= 0;
    }

    static DomainSet of(Collection<String> domains) {
        LongList l = new LongList(domains.size());
        for (String d : domains) l.add(Domains.hash(d, 0));
        return new DomainSet(sortUnique(l.a, l.n));
    }

    static long[] sortUnique(long[] a, int n) {
        long[] b = Arrays.copyOf(a, n);
        Arrays.sort(b);
        int m = 0;
        for (long v : b) if (m == 0 || v != b[m - 1]) b[m++] = v;
        return m == b.length ? b : Arrays.copyOf(b, m);
    }

    /** Order-independent fingerprint, used to tell "downloaded again but unchanged". */
    static long checksum(long[] sorted) {
        long c = sorted.length * 0x9E3779B97F4A7C15L;
        for (long v : sorted) c = Long.rotateLeft(c ^ v, 13) * 0xff51afd7ed558ccdL;
        return c;
    }

    /** Written to a temp file and renamed, so a failed update never leaves a half-written list. */
    static void write(File f, long[] a) throws IOException {
        File tmp = new File(f.getPath() + ".tmp");
        ByteBuffer bb = ByteBuffer.allocate(a.length * 8);
        bb.asLongBuffer().put(a);
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(bb.array());
            out.getFD().sync();
        }
        if (!tmp.renameTo(f)) throw new IOException("could not save " + f.getName());
    }

    static long[] read(File f) throws IOException {
        if (!f.exists()) return new long[0];
        byte[] bytes = new byte[(int) f.length()];
        try (DataInputStream in = new DataInputStream(new FileInputStream(f))) {
            in.readFully(bytes);
        }
        long[] a = new long[bytes.length / 8];
        ByteBuffer.wrap(bytes).asLongBuffer().get(a);
        return a;
    }
}

final class LongList {
    long[] a;
    int n;

    LongList(int capacity) {
        a = new long[Math.max(16, capacity)];
    }

    void add(long v) {
        if (n == a.length) a = Arrays.copyOf(a, n * 2);
        a[n++] = v;
    }

    void addAll(long[] v) {
        if (n + v.length > a.length) a = Arrays.copyOf(a, Math.max(n + v.length, a.length * 2));
        System.arraycopy(v, 0, a, n, v.length);
        n += v.length;
    }
}
