'use strict';
'require baseclass';

return baseclass.extend({
    /* Returns @p value, or '-' if it is missing. */
    orDash(value) {
        return value === undefined || value === null || value === '' ? '-' : value;
    },

    /* Formats the epoch seconds @p seconds as a date and time of the browser. */
    formatTime(seconds) {
        return seconds ? new Date(seconds * 1000).toLocaleString() : '-';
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

    /* Formats @p value (bytes per second) with a binary prefix, such as "1.5 KiB/s". */
    formatRate(value) {
        return '%1024.1mB/s'.format(value || 0);
    },

    /* Formats @p value (bytes) with a binary prefix, such as "1.50 MiB". */
    formatBytes(value) {
        return '%1024.2mB'.format(value || 0);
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
