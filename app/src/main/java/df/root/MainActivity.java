package df.root;

import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.util.Log;
import android.view.View;
import android.view.WindowManager;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import df.root.databinding.ActivityMainBinding;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

public class MainActivity extends AppCompatActivity implements IReporter {

    private static final String TAG = "dfroot";
    public static final String EXTRA_OPEN_MANAGER = "df.root.OPEN_MANAGER";

    private ActivityMainBinding binding;
    private final Handler mMain = new Handler(Looper.getMainLooper());
    private final Executor mExec = Executors.newSingleThreadExecutor();
    private final Executor mCmd = Executors.newSingleThreadExecutor();
    // KURAL bekcisi: load sadece pencere acikken (panic/Odin korumasi).
    public static volatile boolean foreground = false;
    // Single-flight guard: bir native exploit calisirken yeni activity
    // instance'i olusturulsa bile ikinci bir run baslamasin (global SA
    // degiskenlerini ve carrier page-cache'ini ezerdi).
    public static volatile boolean runActive = false;
    private PowerManager.WakeLock mBootWl;

    private File traceFile() {
        try {
            File dir = createDeviceProtectedStorageContext().getFilesDir().getParentFile();
            return dir == null ? null : new File(dir, "trace.log");
        } catch (Throwable t) {
            return null;
        }
    }

    private void resetTrace() {
        File f = traceFile();
        if (f == null) return;
        synchronized (MainActivity.class) {
            try (FileOutputStream out = new FileOutputStream(f, false)) {
                // truncate
            } catch (Throwable ignored) {}
        }
    }

    private void appendTrace(String msg) {
        try {
            File dir = createDeviceProtectedStorageContext().getFilesDir().getParentFile();
            if (dir != null) {
                if (!dir.exists()) dir.mkdirs();
                File trace = new File(dir, "trace.log");
                String line = System.currentTimeMillis() + " " + msg;
                try (FileOutputStream out = new FileOutputStream(trace, true)) {
                    out.write(line.getBytes(StandardCharsets.UTF_8));
                    out.getFD().sync();
                }
            }
        } catch (Throwable ignored) {}
    }

    private void refreshTrace() {
        if (binding == null) return;
        File f = traceFile();
        if (f == null || !f.isFile()) return;
        String text;
        try {
            byte[] all;
            synchronized (MainActivity.class) {
                all = java.nio.file.Files.readAllBytes(f.toPath());
            }
            int max = 64 * 1024;
            int start = Math.max(0, all.length - max);
            text = new String(all, start, all.length - start, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return;
        }
        if (!text.equals(binding.outputView.getText().toString())) {
            binding.outputView.setText(text);
            binding.outputScroll.post(() -> binding.outputScroll.fullScroll(View.FOCUS_DOWN));
        }
    }

    private final Runnable mTracePoll = new Runnable() {
        @Override
        public void run() {
            refreshTrace();
            if (runActive || ExploitService.isRunning()) {
                mMain.postDelayed(this, 1000);
            }
        }
    };

    @Override
    public void report(String msg) {
        synchronized (MainActivity.class) { appendTrace(msg); }
        Log.i(TAG, msg.trim());
        mMain.post(() -> {
            binding.outputView.append(msg);
            binding.outputScroll.post(() -> binding.outputScroll.fullScroll(View.FOCUS_DOWN));
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        foreground = true;
        ExploitRunner.setForeground(true);
        mMain.removeCallbacks(mTracePoll);
        refreshTrace();
        if (runActive || ExploitService.isRunning()) {
            mMain.postDelayed(mTracePoll, 300);
        }
        if (ExploitRunner.pendingManagerLaunch) {
            ExploitRunner.pendingManagerLaunch = false;
            try {
                ExploitRunner.launchManager(getApplicationContext(), this);
            } catch (Exception e) {
                report("manager launch FAILED: " + e + "\n");
            }
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (intent != null && intent.getBooleanExtra(EXTRA_OPEN_MANAGER, false)) {
            intent.removeExtra(EXTRA_OPEN_MANAGER);
            ExploitRunner.pendingManagerLaunch = true;
        }
    }

    @Override
    protected void onPause() {
        mMain.removeCallbacks(mTracePoll);
        foreground = false;
        if (!runActive && !ExploitService.isRunning()) {
            ExploitRunner.setForeground(false);
        }
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        mMain.removeCallbacks(mTracePoll);
        if (mBootWl != null) {
            try { mBootWl.release(); } catch (Exception ignored) {}
            mBootWl = null;
        }
        super.onDestroy();
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (getIntent() != null && getIntent().getBooleanExtra(EXTRA_OPEN_MANAGER, false)) {
            getIntent().removeExtra(EXTRA_OPEN_MANAGER);
            ExploitRunner.pendingManagerLaunch = true;
        }
        binding = ActivityMainBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());
        setSupportActionBar(binding.toolbar);
        // Baslik koddan (layout onbelleklerine karsi garanti):
        // "DFRoot for S21" + baz firmware kucuk puntoyla.
        if (getSupportActionBar() != null) {
            android.text.SpannableStringBuilder sb =
                    new android.text.SpannableStringBuilder("DFRoot for S21  ");
            int start = sb.length();
            sb.append("(G998BXXSBGXDH)");
            sb.setSpan(new android.text.style.RelativeSizeSpan(0.6f),
                    start, sb.length(),
                    android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            sb.setSpan(new android.text.style.StyleSpan(android.graphics.Typeface.ITALIC),
                    start, sb.length(),
                    android.text.Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            getSupportActionBar().setTitle(sb);
            getSupportActionBar().setSubtitle("(@diabl0w github/xda)");
        }

        // o1s v57+: same-boot reruns allowed (worker unlinks stale
        // markers at start and re-arms atomically). Never gate on /dev/df.
        // But never enable while a native run is still active.
        binding.btnRun.setEnabled(!runActive);

        binding.btnRun.setOnClickListener(v -> {
            if (runActive) {
                report("run already active; ignoring tap\n");
                return;
            }
            runActive = true;
            ExploitService.start(this);
            ExploitRunner.setForeground(true);
            binding.btnRun.setEnabled(false);
            binding.btnKsu.setEnabled(false);
            resetTrace();
            binding.outputView.setText("");
            boolean softReboot = binding.switchManualSoftReboot.isChecked();
            mExec.execute(() -> runFullChain(softReboot, false));
        });

        binding.btnKsu.setOnClickListener(v -> {
            binding.btnKsu.setEnabled(false);
            mCmd.execute(() -> {
                try {
                    ExploitRunner.loadKsu(this, this);
                } catch (Exception e) {
                    report("loadKsu FAILED: " + e + "\n");
                } finally {
                    mMain.post(() -> binding.btnKsu.setEnabled(true));
                }
            });
        });

        binding.btnShell.setOnClickListener(v -> {
            String cmd = binding.shellInput.getText().toString().trim();
            if (cmd.isEmpty()) return;
            mCmd.execute(() -> ExploitRunner.sudShell(this, cmd));
        });

        ComponentName bootReceiver = new ComponentName(this, BootReceiver.class);
        int state = getPackageManager().getComponentEnabledSetting(bootReceiver);
        boolean bootEnabled = state == PackageManager.COMPONENT_ENABLED_STATE_ENABLED;
        binding.switchBootStart.setChecked(bootEnabled);
        binding.switchBootStart.setOnCheckedChangeListener((btn, checked) -> {
            getPackageManager().setComponentEnabledSetting(bootReceiver,
                checked ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                        : PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                PackageManager.DONT_KILL_APP);
            binding.switchAutoSoftReboot.setEnabled(checked);
        });

        boolean autoSoftReboot = createDeviceProtectedStorageContext()
                .getSharedPreferences("dfroot", MODE_PRIVATE)
                .getBoolean("auto_soft_reboot", true);
        binding.switchAutoSoftReboot.setChecked(autoSoftReboot);
        binding.switchAutoSoftReboot.setEnabled(bootEnabled);
        binding.switchAutoSoftReboot.setOnCheckedChangeListener((btn, checked) ->
            createDeviceProtectedStorageContext()
                .getSharedPreferences("dfroot", MODE_PRIVATE)
                .edit().putBoolean("auto_soft_reboot", checked).apply());

        // Bildirim izni (Android 13+): boot bildirimi icin sart.
        // Manuel acilista istenir (boot'ta sorulamaz).
        if (Build.VERSION.SDK_INT >= 33 &&
                checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(
                    new String[]{ android.Manifest.permission.POST_NOTIFICATIONS }, 0xB00);
        }

        // Boot zinciri: bildirimden/otomatik gelen activity pencereyi acar,
        // exploit+load'u kendisi kosar. On planli calisma arka planda da
        // foreground service (ExploitService) ile devam eder.
        if (getIntent() != null && getIntent().getBooleanExtra(BootReceiver.EXTRA_AUTOBOOT, false)) {
            if (Build.VERSION.SDK_INT >= 27) {
                setShowWhenLocked(true);
                setTurnScreenOn(true);
            }
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            mBootWl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "dfroot:autoboot");
            mBootWl.acquire(10 * 60 * 1000L);
            resetTrace();
            report("=== autoboot: window open, starting ===\n");
            binding.btnRun.setEnabled(false);
            binding.btnKsu.setEnabled(false);
            binding.outputView.setText("");
            if (runActive) {
                report("=== autoboot skipped: run already active ===\n");
            } else {
                runActive = true;
                ExploitService.start(this);
                ExploitRunner.setForeground(true);
                boolean softReboot = createDeviceProtectedStorageContext()
                        .getSharedPreferences("dfroot", MODE_PRIVATE)
                        .getBoolean("auto_soft_reboot", true);
                mExec.execute(() -> runFullChain(softReboot, true));
            }
        }
    }

    private void runFullChain(boolean softReboot, boolean autoboot) {
        final String tag = autoboot ? "autoboot" : "run";
        final int[] rcBox = new int[]{ -1 };
        ExploitService.start(this);
        ExploitRunner.setForeground(true);
        mMain.post(() -> getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON));
        Thread exploit = new Thread(() -> {
            try {
                rcBox[0] = ExploitRunner.run(getApplicationContext(), this, softReboot, false);
            } catch (Exception e) {
                Log.e(TAG, "exploit exception", e);
                report("\n" + tag + " exploit exception: " + e + "\n");
            } finally {
                runActive = false;
                mMain.post(() -> binding.btnRun.setEnabled(true));
            }
        }, "dfroot-exploit");
        try {
            exploit.start();
            for (int i = 0; i < 30 && !foreground; i++) {
                try { Thread.sleep(1000); } catch (InterruptedException ie) { break; }
            }
            boolean ready = false;
            for (int i = 0; i < 1200; i++) {
                if (new java.io.File("/dev/df").exists()) { ready = true; break; }
                try { Thread.sleep(1000); } catch (InterruptedException ie) { break; }
            }
            if (!ready) {
                report(tag + ": exploit FAILED (no /dev/df in 1200s, rc=" + rcBox[0] + ")\n");
                mMain.post(() -> {
                    binding.btnKsu.setEnabled(true);
                    getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                    Toast.makeText(this, "DFRoot: exploit failed", Toast.LENGTH_LONG).show();
                });
                return;
            }
            try { Thread.sleep(2000); } catch (InterruptedException ie) { return; }
            report(tag + ": exploit ok, loading KernelSU (background-safe)\n");
            try {
                ExploitRunner.loadKsu(this, this);
                report(tag + ": DONE\n");
                if (autoboot) BootReceiver.cancelBootNotification(this);
                mMain.post(() -> Toast.makeText(this, "DFRoot: SUCCESS", Toast.LENGTH_LONG).show());
            } catch (Exception e) {
                report(tag + " loadKsu FAILED: " + e + "\n");
                mMain.post(() -> Toast.makeText(this, "DFRoot: load failed", Toast.LENGTH_LONG).show());
            } finally {
                mMain.post(() -> {
                    binding.btnRun.setEnabled(!runActive);
                    binding.btnKsu.setEnabled(true);
                    getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                });
            }
        } finally {
            ExploitService.stop(this);
        }
    }
}
