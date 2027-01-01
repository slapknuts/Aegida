package app.aegida.phone;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;

/** Checks in about every 15 minutes (Android's shortest interval; less often while the phone sleeps). Scans every 6 hours. */
public final class SyncJob extends JobService {
    private static final int ID = 1;

    static void schedule(Context c) {
        JobScheduler js = c.getSystemService(JobScheduler.class);
        if (js.getPendingJob(ID) != null) return;       // rescheduling would restart the clock
        js.schedule(new JobInfo.Builder(ID, new ComponentName(c, SyncJob.class))
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY).setPeriodic(15 * 60 * 1000L).setPersisted(true).build());
    }

    static void cancel(Context c) {
        c.getSystemService(JobScheduler.class).cancel(ID);
    }

    @Override public boolean onStartJob(final JobParameters p) {
        new Thread(new Runnable() {
            @Override public void run() {
                try {
                    Phone.agent(SyncJob.this).sync(false, System.currentTimeMillis());
                } finally {
                    jobFinished(p, false);      // a failed check-in waits for the next period
                }
            }
        }, "aegida-sync").start();
        return true;
    }

    @Override public boolean onStopJob(JobParameters p) {
        return false;
    }
}
