// Checks that a late reply of the devices view never shows a dialog that is outdated: one that
// was closed, or replaced by another dialog, while the reply was on its way.
//
// It runs the view with node, with LuCI and its calls replaced by stubs whose replies come only
// when the test lets them. Usage: node dialogs_test.js <devices.js>
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');

const source = fs.readFileSync(process.argv[2], 'utf8');

/* Returns a fresh view with its stubs: the dialogs shown, the notifications and the replies that
 * wait for release(). */
function setUp() {
    const classes = new Set();
    const shown = [];
    const notes = [];
    const waiting = [];
    const reply = (value, fail) => new Promise((resolve, reject) =>
        waiting.push(() => (fail ? reject(new Error('failed')) : resolve(value))));
    let historyFails = false;

    global.document = { body: { classList: {
        add: name => classes.add(name),
        remove: name => classes.delete(name),
        contains: name => classes.has(name)
    } } };
    const ui = {
        showModal: title => {
            classes.add('modal-overlay-active');
            shown.push(String(title));
        },
        hideModal: () => classes.delete('modal-overlay-active'),
        createHandlerFn: () => () => {}
    };
    const common = {
        callDevice: mac => reply({ mac, name: 'device ' + mac }),
        callModuleDevice: () => reply({ hours: [], current: 0 }, historyFails),
        getSeries: () => Promise.resolve(null),
        callAlerts: () => Promise.resolve({}),
        callStatus: () => Promise.resolve({}),
        orDash: value => value || '-',
        formatTime: value => String(value),
        listTable: () => ({}),
        notify: text => notes.push(text),
        trafficChart: () => ({})
    };
    const flows = { hoursContent: () => [], flowStatsContent: () => ({}), osCell: () => ({}),
        modelText: () => '' };
    const E = () => ({ appendChild() {}, addEventListener() {}, style: {} });
    const L = { resolveDefault: promise => promise, resource: path => path };
    const rpc = { declare: () => () => Promise.resolve({}) };
    const uci = { get: () => null, sections: () => [] };

    String.prototype.format = function () { return String(this); };
    const view = new Function('view', 'ui', 'rpc', 'uci', 'common', 'flows', 'E', '_', 'L',
        'fetch', source)({ extend: object => object }, ui, rpc, uci, common, flows, E,
        text => text, L, () => Promise.reject(new Error('no vendors')));
    view.readonly = true;
    view.vendors = null;

    return {
        view, ui, shown, notes,
        failHistory: () => { historyFails = true; },
        /* Lets every waiting reply come, and the code that awaits them run. */
        release: async () => {
            while (waiting.length)
                waiting.shift()();
            for (let i = 0; i < 50; i++)
                await null;
        }
    };
}

const cases = {
    'the history of a dialog closed meanwhile does not open'() {
        const t = setUp();
        t.ui.showModal('device A');
        t.shown.length = 0;
        const done = t.view.showFlowHours({ mac: 'A' });
        t.ui.hideModal();
        return t.release().then(() => done).then(() => assert.deepEqual(t.shown, []));
    },
    'the history does not replace the dialog of another device'() {
        const t = setUp();
        t.ui.showModal('device A');
        const history = t.view.showFlowHours({ mac: 'A' });
        t.ui.hideModal();
        const device = t.view.showDevice({ mac: 'B' });
        t.shown.length = 0;
        return t.release().then(() => Promise.all([ history, device ]))
            .then(() => assert.deepEqual(t.shown, [ 'device B' ]));
    },
    'a device closed before its reply does not open'() {
        const t = setUp();
        t.ui.showModal('flows of A');
        t.shown.length = 0;
        const done = t.view.showDevice({ mac: 'A' });
        t.ui.hideModal();
        return t.release().then(() => done).then(() => assert.deepEqual(t.shown, []));
    },
    'a device opens normally'() {
        const t = setUp();
        const done = t.view.showDevice({ mac: 'C' });
        return t.release().then(() => done).then(() => assert.deepEqual(t.shown, [ 'device C' ]));
    }
};

// The confirmations replace the dialog of the device, and a late reply must leave them.
for (const [ action, title ] of [ [ 'confirmIgnore', 'Ignore alerts' ],
    [ 'confirmForget', 'Forget device' ] ]) {
    for (const fail of [ false, true ]) {
        cases['a %s history leaves the confirmation %s'.replace('%s', fail ? 'failed' : 'late')
            .replace('%s', title)] = () => {
            const t = setUp();
            if (fail)
                t.failHistory();
            t.ui.showModal('device A');
            const history = t.view.showFlowHours({ mac: 'A' });
            t.view[action]('A');
            t.shown.length = 0;
            return t.release().then(() => history).then(() => {
                assert.deepEqual(t.shown, []);
                assert.deepEqual(t.notes, []);
            });
        };
    }
}

(async () => {
    let failed = 0;
    for (const [ name, run ] of Object.entries(cases)) {
        try {
            await run();
            console.log('ok', name);
        } catch (e) {
            failed++;
            console.log('FAIL', name, '\n', e.message);
        }
    }
    process.exit(failed ? 1 : 0);
})();
