package com.tong.passwordvault;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import java.lang.ref.WeakReference;

/** Only an explicit one-shot chooser PendingIntent can reach this non-exported receiver. */
public final class ShareChosenReceiver extends BroadcastReceiver {
    private static WeakReference<MainActivity> activity = new WeakReference<>(null);
    static void attach(MainActivity current) { activity = new WeakReference<>(current); }
    static void detach(MainActivity current) { if (activity.get() == current) activity.clear(); }
    @Override public void onReceive(Context context, Intent intent) {
        MainActivity current = activity.get();
        if (current != null && intent != null) current.shareChosen(intent.getStringExtra("token"));
    }
}
