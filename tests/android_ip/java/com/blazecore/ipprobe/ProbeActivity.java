package com.blazecore.ipprobe;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;

public final class ProbeActivity extends Activity {
    private String config;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        if (getIntent().getBooleanExtra("stop", false)) {
            stopService(new Intent(this, ProbeService.class)); finish(); return;
        }
        config = getIntent().getStringExtra("config");
        Intent consent = VpnService.prepare(this);
        if (consent == null) launch(); else startActivityForResult(consent, 1);
    }
    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == 1 && result == RESULT_OK) launch(); else finish();
    }
    private void launch() {
        startForegroundService(new Intent(this, ProbeService.class).putExtra("config", config));
        finish();
    }
}
