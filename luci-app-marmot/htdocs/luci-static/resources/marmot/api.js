'use strict';
'require baseclass';
'require rpc';

/* The thresholds of the alert type device_traffic, which a device can set for itself: the name in
 * the daemon (the option of the module load_rules is "device_" and the name) and the title. */
const TRAFFIC_FIELDS = [
    [ 'download_info_mbps', _('Download info') ],
    [ 'download_warning_mbps', _('Download warning') ],
    [ 'download_critical_mbps', _('Download critical') ],
    [ 'upload_info_mbps', _('Upload info') ],
    [ 'upload_warning_mbps', _('Upload warning') ],
    [ 'upload_critical_mbps', _('Upload critical') ]
];

const callStatus = rpc.declare({
    object: 'marmot',
    method: 'status',
    expect: { '': {} }
});

const callDevices = rpc.declare({
    object: 'marmot',
    method: 'devices',
    params: [ 'offset', 'limit' ],
    expect: { '': {} }
});

const callDevice = rpc.declare({
    object: 'marmot',
    method: 'device',
    params: [ 'mac' ],
    expect: { '': {} },
    reject: true
});

const callPorts = rpc.declare({
    object: 'marmot',
    method: 'ports',
    params: [ 'offset', 'limit', 'switch', 'port' ],
    expect: { '': {} },
    reject: true
});

const callAlerts = rpc.declare({
    object: 'marmot',
    method: 'alerts',
    params: [ 'state', 'offset', 'limit', 'subject' ],
    expect: { '': {} }
});

const callIgnoreList = rpc.declare({
    object: 'marmot',
    method: 'ignore_list',
    expect: { rules: [] }
});

const callMetrics = rpc.declare({
    object: 'marmot',
    method: 'metrics',
    params: [ 'module', 'series', 'period', 'points' ],
    expect: { '': {} },
    reject: true
});

const callModuleDevice = rpc.declare({
    object: 'marmot',
    method: 'module_device',
    params: [ 'module', 'mac' ],
    expect: { '': {} },
    reject: true
});

const callDeviceSet = rpc.declare({
    object: 'marmot',
    method: 'device_set',
    params: [ 'mac', 'name', 'watched', 'description' ].concat(
        TRAFFIC_FIELDS.map(([ field ]) => field)),
    reject: true
});

const callAlertDisregard = rpc.declare({
    object: 'marmot',
    method: 'alert_disregard',
    params: [ 'id' ],
    reject: true
});

const callIgnoreAdd = rpc.declare({
    object: 'marmot',
    method: 'ignore_add',
    params: [ 'alert_type', 'subject' ],
    reject: true
});

const callIgnoreDel = rpc.declare({
    object: 'marmot',
    method: 'ignore_del',
    params: [ 'id' ],
    reject: true
});

const callForgetDevice = rpc.declare({
    object: 'marmot',
    method: 'forget_device',
    params: [ 'mac' ],
    reject: true
});

const callNotificationsMute = rpc.declare({
    object: 'marmot',
    method: 'notifications_mute',
    params: [ 'mute', 'minutes' ],
    reject: true
});

const callTestNotification = rpc.declare({
    object: 'marmot',
    method: 'test_notification',
    params: [ 'channel' ],
    reject: true
});

return baseclass.extend({
    TRAFFIC_FIELDS,
    callStatus,
    callDevices,
    callDevice,
    callPorts,
    callAlerts,
    callIgnoreList,
    callMetrics,
    callModuleDevice,
    callDeviceSet,
    callAlertDisregard,
    callIgnoreAdd,
    callIgnoreDel,
    callForgetDevice,
    callNotificationsMute,
    callTestNotification,

    /* Returns the series list of the module @p module, or null if the module does not answer
     * (it is not installed or not running). */
    listSeries(module) {
        return callMetrics(module).then(reply => reply.series || [], () => null);
    },

    /* Returns {id, step, points} of a series for the last @p period seconds, or null if the
     * series does not exist. */
    getSeries(module, id, period, points) {
        return callMetrics(module, id, period, points).then(reply => reply, () => null);
    },

    /* Tells whether the failed call @p error was refused by the daemon as not found or as an
     * invalid argument (ubus status 4 or 2). LuCI names the status only in the message. A daemon
     * that does not run gives status 4 too, so a caller also asks whether the daemon answers. */
    refused(error) {
        const match = /ubus code (\d+)/.exec(String((error && error.message) || ''));

        return match !== null && (match[1] === '4' || match[1] === '2');
    },

    /* Returns the text of the failed call @p error for the user: the first line of its message,
     * as LuCI adds a stack trace to the rest. The status 8 is the daemon refusing a change, which
     * LuCI gives without the reason, so that is explained. */
    errorText(error) {
        const text = String((error && error.message) || error);

        if (/ubus code 8\b/.test(text))
            return _('Marmot cannot store the change now. Its storage may be unavailable, its user file damaged or a limit reached, the warnings on the Overview tell which.');

        return text.split('\n')[0];
    }
});
