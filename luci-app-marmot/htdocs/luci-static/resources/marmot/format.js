'use strict';
'require baseclass';

return baseclass.extend({
    /* Returns @p value, or '-' if it is missing. */
    orDash(value) {
        return value === undefined || value === null || value === '' ? '-' : value;
    },

    /* Returns how long ago the epoch seconds @p seconds were, or how far ahead they are, in the
     * largest whole unit, such as "5 min ago" or "in 2 h". */
    relativeTime(seconds) {
        const diff = Math.abs(Date.now() / 1000 - seconds);
        const future = seconds > Date.now() / 1000;

        if (diff < 60)
            return _('just now');

        if (diff < 3600) {
            const minutes = Math.floor(diff / 60);

            return future ? _('in %d min').format(minutes) : _('%d min ago').format(minutes);
        }

        if (diff < 86400) {
            const hours = Math.floor(diff / 3600);

            return future ? _('in %d h').format(hours) : _('%d h ago').format(hours);
        }

        const days = Math.floor(diff / 86400);

        return future ? _('in %d d').format(days) : _('%d d ago').format(days);
    },

    /* Formats the epoch seconds @p seconds as a date and time of the browser, without seconds,
     * followed by the time since then, which is kept on one line in a narrow column. */
    formatTime(seconds) {
        if (!seconds)
            return '-';

        return '%s (%s)'.format(new Date(seconds * 1000).toLocaleString([], {
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit'
        }), this.relativeTime(seconds).replace(/ /g, '\u00a0'));
    },

    /* Formats the epoch seconds @p seconds as a short date and time of the browser, for the
     * axis of a chart. */
    formatStamp(seconds) {
        return new Date(seconds * 1000).toLocaleString([], {
            day: 'numeric',
            month: 'short',
            hour: '2-digit',
            minute: '2-digit'
        });
    },

    /* Formats the epoch seconds @p seconds as the time of day of the browser, such as "10:37". */
    formatClock(seconds) {
        return new Date(seconds * 1000).toLocaleTimeString([], {
            hour: '2-digit',
            minute: '2-digit'
        });
    },

    /* Formats the time span @p seconds with its two largest units, such as "2 h 5 min". A negative
     * span, after the clock was set back, counts as 0. */
    formatDuration(seconds) {
        seconds = Math.max(0, seconds);

        if (seconds < 60)
            return _('%d s').format(Math.floor(seconds));

        if (seconds < 3600)
            return _('%d min').format(Math.floor(seconds / 60));

        if (seconds < 86400) {
            const hours = Math.floor(seconds / 3600);
            const minutes = Math.floor(seconds % 3600 / 60);

            return minutes ? _('%d h %d min').format(hours, minutes) : _('%d h').format(hours);
        }

        const days = Math.floor(seconds / 86400);
        const hours = Math.floor(seconds % 86400 / 3600);

        return hours ? _('%d d %d h').format(days, hours) : _('%d d').format(days);
    },

    /* Formats @p value (bytes per second) with a binary prefix, such as "1.5 KiB/s", or as
     * bytes below 1024. */
    formatRate(value) {
        if (!(value >= 1024))
            return '%d B/s'.format(Math.round(value || 0));

        return '%1024.1mB/s'.format(value);
    },

    /* Formats @p value (bytes) with a binary prefix, such as "1.50 MiB", or as bytes below 1024. */
    formatBytes(value) {
        if (!(value >= 1024))
            return '%d B'.format(Math.round(value || 0));

        return '%1024.2mB'.format(value);
    },

    /* Formats @p value (percent) without decimals. */
    formatPercent(value) {
        return '%d %%'.format(Math.round(value || 0));
    },

    /* Returns the value of the key @p key in the table @p table, or undefined if the table has
     * no such key of its own. An inherited name such as "constructor" is not a key. */
    ownValue(table, key) {
        return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined;
    }
});
