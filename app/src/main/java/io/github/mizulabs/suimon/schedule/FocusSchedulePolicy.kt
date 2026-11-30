package io.github.mizulabs.suimon.schedule

import io.github.mizulabs.suimon.data.SuimonPreferences
import java.util.Calendar
import java.util.Locale
import java.util.TimeZone

object FocusSchedulePolicy {

    fun isWithinFocusWindow(
        nowMillis: Long,
        startHour: Int = SuimonPreferences.DEFAULT_START_HOUR,
        startMinute: Int = SuimonPreferences.DEFAULT_START_MINUTE,
        endHour: Int = SuimonPreferences.DEFAULT_END_HOUR,
        endMinute: Int = SuimonPreferences.DEFAULT_END_MINUTE,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): Boolean {
        val cal = Calendar.getInstance(timeZone).apply { timeInMillis = nowMillis }
        val currentMinutes = cal.get(Calendar.HOUR_OF_DAY) * 60 + cal.get(Calendar.MINUTE)
        val startTotal = startHour * 60 + startMinute
        val endTotal = endHour * 60 + endMinute

        return if (startTotal == endTotal) {
            false
        } else if (startTotal < endTotal) {
            currentMinutes in startTotal until endTotal
        } else {
            // Overnight window, e.g. 19:00 -> 06:00
            currentMinutes >= startTotal || currentMinutes < endTotal
        }
    }

    fun isWithinFocusWindow(
        nowMillis: Long,
        prefs: SuimonPreferences,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): Boolean = isWithinFocusWindow(
        nowMillis = nowMillis,
        startHour = prefs.startHour,
        startMinute = prefs.startMinute,
        endHour = prefs.endHour,
        endMinute = prefs.endMinute,
        timeZone = timeZone,
    )

    fun shouldVpnBeActive(
        prefs: SuimonPreferences,
        nowMillis: Long,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): Boolean {
        if (prefs.manualFocusActive) return true
        if (!prefs.scheduleEnabled) return false
        val inWindow = isWithinFocusWindow(nowMillis, prefs, timeZone)
        val bypassed = nowMillis < prefs.overrideBypassUntilEpochMillis
        return inWindow && !bypassed
    }

    fun requiresStrictFrictionToStop(
        prefs: SuimonPreferences,
        nowMillis: Long,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): Boolean {
        return prefs.scheduleEnabled && isWithinFocusWindow(nowMillis, prefs, timeZone)
    }

    fun nextOccurrenceMillis(
        nowMillis: Long,
        targetHour: Int,
        targetMinute: Int,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): Long {
        val cal = Calendar.getInstance(timeZone).apply {
            timeInMillis = nowMillis
            set(Calendar.HOUR_OF_DAY, targetHour)
            set(Calendar.MINUTE, targetMinute)
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
        }
        if (cal.timeInMillis <= nowMillis) {
            cal.add(Calendar.DAY_OF_YEAR, 1)
        }
        return cal.timeInMillis
    }

    fun currentWindowEndMillis(
        nowMillis: Long,
        prefs: SuimonPreferences,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): Long {
        return nextOccurrenceMillis(
            nowMillis = nowMillis,
            targetHour = prefs.endHour,
            targetMinute = prefs.endMinute,
            timeZone = timeZone,
        )
    }

    fun nextWindowStartMillis(
        nowMillis: Long,
        prefs: SuimonPreferences,
        timeZone: TimeZone = TimeZone.getDefault(),
    ): Long {
        return nextOccurrenceMillis(
            nowMillis = nowMillis,
            targetHour = prefs.startHour,
            targetMinute = prefs.startMinute,
            timeZone = timeZone,
        )
    }

    fun formatTime(hour: Int, minute: Int): String {
        return String.format(Locale.US, "%02d:%02d", hour, minute)
    }

    fun formatCountdown(remainingMillis: Long): String {
        val totalSeconds = (remainingMillis.coerceAtLeast(0L)) / 1000L
        val hours = totalSeconds / 3600L
        val minutes = (totalSeconds % 3600L) / 60L
        val seconds = totalSeconds % 60L
        return String.format(Locale.US, "%02d:%02d:%02d", hours, minutes, seconds)
    }
}
