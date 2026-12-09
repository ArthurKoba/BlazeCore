package com.blazecore.ipprobe;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

public final class ProbeActivity extends Activity {
    private String config;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        dispatch(getIntent());
    }
    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        dispatch(intent);
    }
    private void dispatch(Intent intent) {
        if (intent.getBooleanExtra("stop", false)) {
            startService(new Intent(this, ProbeService.class).setAction(ProbeService.ACTION_STOP));
            finish();
            return;
        }
        config = intent.getStringExtra("config");
        if (config == null || config.isEmpty()) {
            finish();
            return;
        }
        Intent consent = VpnService.prepare(this);
        if (consent == null) launch(); else startActivityForResult(consent, 1);
    }
    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == 1 && result == RESULT_OK) launch(); else finish();
    }
    private void launch() {
        startForegroundService(new Intent(this, ProbeService.class)
            .setAction(ProbeService.ACTION_START).putExtra("config", config));
        finish();
    }
}
