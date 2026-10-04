package com.tong.passwordvault;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.List;
import java.util.UUID;

/** Read-only, individually granted files in the original private cache/share directory. */
public final class ShareProvider extends ContentProvider {
    static final long CACHE_TTL_MS = 30 * 60 * 1000L;
    private static final String SUFFIX = ".shareprovider";
    private static File shareDir(Context context) { return new File(context.getCacheDir(), "share"); }
    public static Uri uriFor(Context context, File file) {
        return new Uri.Builder().scheme("content").authority(context.getPackageName() + SUFFIX)
                .appendPath(file.getName()).build();
    }
    static File create(Context context, String name) throws IOException {
        cleanExpired(context);
        File dir = shareDir(context);
        if (!dir.exists() && !dir.mkdirs()) throw new IOException("cache unavailable");
        File target = new File(dir, UUID.randomUUID() + "_" + VaultPolicy.safeName(name));
        if (!target.getCanonicalFile().getParentFile().equals(dir.getCanonicalFile())) throw new IOException();
        if (!target.createNewFile()) throw new IOException("duplicate cache name");
        return target;
    }
    static void remove(Context context, File file) {
        try {
            File dir = shareDir(context).getCanonicalFile();
            if (!file.getCanonicalFile().getParentFile().equals(dir)) return;
            context.revokeUriPermission(uriFor(context, file), android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION);
            file.delete();
        } catch (Exception ignored) { }
    }
    static void cleanExpired(Context context) {
        File[] files = shareDir(context).listFiles();
        if (files == null) return;
        long now = System.currentTimeMillis();
        for (File file : files) {
            if (file.isFile() && (now - file.lastModified() > CACHE_TTL_MS || file.lastModified() > now + CACHE_TTL_MS))
                remove(context, file);
        }
    }
    private File resolve(Uri uri) throws FileNotFoundException {
        Context context = getContext();
        if (context == null || !"content".equals(uri.getScheme())
                || !(context.getPackageName() + SUFFIX).equals(uri.getAuthority())) throw new FileNotFoundException();
        List<String> segments = uri.getPathSegments();
        if (segments.size() != 1) throw new FileNotFoundException();
        String name = segments.get(0);
        if (name.isEmpty() || name.contains("/") || name.contains("\\") || name.contains(".."))
            throw new FileNotFoundException();
        try {
            File dir = shareDir(context).getCanonicalFile();
            File file = new File(dir, name).getCanonicalFile();
            if (!file.getParentFile().equals(dir) || !file.isFile()
                    || System.currentTimeMillis() - file.lastModified() > CACHE_TTL_MS) throw new FileNotFoundException();
            return file;
        } catch (IOException unavailable) { throw new FileNotFoundException(); }
    }
    @Override public boolean onCreate() { return true; }
    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!"r".equals(mode)) throw new FileNotFoundException("read only");
        return ParcelFileDescriptor.open(resolve(uri), ParcelFileDescriptor.MODE_READ_ONLY);
    }
    @Override public String getType(Uri uri) {
        String name = uri.getLastPathSegment();
        if (name == null) return "application/octet-stream";
        if (name.endsWith(".json")) return "application/json";
        if (name.endsWith(".csv")) return "text/csv";
        if (name.endsWith(".txt")) return "text/plain";
        return "application/octet-stream";
    }
    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] args, String sortOrder) {
        try {
            File file = resolve(uri);
            String[] columns = projection == null
                    ? new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE} : projection;
            MatrixCursor cursor = new MatrixCursor(columns, 1);
            Object[] values = new Object[columns.length];
            String name = file.getName();
            if (name.length() > 37 && name.charAt(36) == '_') name = name.substring(37);
            for (int i = 0; i < columns.length; i++) {
                if (OpenableColumns.DISPLAY_NAME.equals(columns[i])) values[i] = name;
                if (OpenableColumns.SIZE.equals(columns[i])) values[i] = file.length();
            }
            cursor.addRow(values);
            return cursor;
        } catch (FileNotFoundException unavailable) { return null; }
    }
    @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException("read only"); }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] args) {
        throw new UnsupportedOperationException("read only");
    }
    @Override public int delete(Uri uri, String selection, String[] args) { throw new UnsupportedOperationException("read only"); }
}
