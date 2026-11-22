'use strict';
'require baseclass';
'require ui';
'require marmot.format as format';

// The styles of the views, loaded once with the first view that needs this module.
if (!document.querySelector('link[href$="marmot/marmot.css"]'))
    document.head.appendChild(E('link', { 'rel': 'stylesheet',
        'href': L.resource('marmot/marmot.css') }));

/* The kind of the badge of a state of a module. */
const MODULE_KINDS = {
    running: 'ok',
    error: 'danger',
    stopped: 'warning'
};

return baseclass.extend({
    /* Shows @p text as a notification of the kind @p type, which is info, warning or danger. */
    notify(text, type) {
        ui.addNotification(null, E('p', {}, [ text ]), type);
    },

    /* Returns the address of the page of the device @p mac. */
    deviceUrl(mac) {
        return L.url('admin/services/marmot/device') + '?mac=' + encodeURIComponent(mac);
    },

    /* Returns the link to the page of the device @p mac with the text @p text. A click on it does
     * not reach a row that is a link too, so that the link can be opened in a new tab. */
    deviceLink(mac, text) {
        return E('a', {
            'href': this.deviceUrl(mac),
            'click': ev => ev.stopPropagation()
        }, [ text ]);
    },

    /* Returns the address of the page of the port @p port of the switch @p switchId, which is
     * empty for a router port. */
    portUrl(switchId, port) {
        return L.url('admin/services/marmot/port') + '?port=' + encodeURIComponent(port) +
            (switchId ? '&switch=' + encodeURIComponent(switchId) : '');
    },

    /* Returns the link to the page of the port @p port of the switch @p switchId with the text
     * @p text, which does not reach a row that is a link too. */
    portLink(switchId, port, text) {
        return E('a', {
            'href': this.portUrl(switchId, port),
            'click': ev => ev.stopPropagation()
        }, [ text ]);
    },

    /* Returns the badge of the kind @p kind (danger, warning, ok, info or muted) with the text
     * @p text, which is only set as text. */
    badge(kind, text) {
        return E('span', { 'class': 'marmot-badge marmot-badge-' + kind }, [ text ]);
    },

    /* Returns the badge of the state of the module @p module. */
    moduleBadge(module) {
        if (!module.enabled)
            return this.badge('muted', _('disabled'));

        return this.badge(format.ownValue(MODULE_KINDS, module.state) || 'info',
            format.orDash(module.state));
    },

    /* Returns the badge of the presence @p online (true, false or undefined). A watched device
     * that is offline is a danger. */
    presenceBadge(online, watched) {
        if (online === undefined)
            return '-';

        if (online)
            return this.badge('ok', _('online'));

        return this.badge(watched ? 'danger' : 'muted', _('offline'));
    },

    /* Returns the badge of the link state @p link ({ carrier, ... }) of a port, or of an unknown
     * one if there is none. */
    linkBadge(link) {
        if (!link)
            return this.badge('muted', _('unknown'));

        return link.carrier ? this.badge('ok', _('up')) : this.badge('danger', _('down'));
    },

    /* Returns the badge of the state @p state of the clock. */
    clockBadge(state) {
        if (state === undefined || state === null || state === '')
            return '-';

        return state === 'synced' ? this.badge('ok', _('synchronized'))
            : this.badge('warning', state);
    },

    /* Makes the add box of the named sections of @p section show @p text in its name input. */
    namePlaceholder(section, text) {
        const render = section.renderSectionAdd;

        section.renderSectionAdd = function(extraClass) {
            const el = render.call(this, extraClass);
            const input = el.querySelector('.cbi-section-create-name');

            if (input)
                input.placeholder = text;

            return el;
        };
    },

    /* Returns a table with the header cells @p titles, for the rows to be added to. */
    makeTable(titles) {
        return E('table', { 'class': 'table' }, [
            E('tr', { 'class': 'tr table-titles' },
                titles.map(title => E('th', { 'class': 'th' }, [ title ])))
        ]);
    },

    /* Returns a table of @p titles with a row for every item of @p items, made by @p toCells. */
    listTable(titles, items, toCells) {
        const table = this.makeTable(titles);

        this.fillTable(table, items.map(toCells), _('None'));

        return table;
    },

    /* Replaces the rows of @p table with @p rows, which are arrays of cells, or shows @p empty.
     * Every cell is passed to E() inside an array, so a string becomes a text node and network
     * text is never read as markup. A row may be given as { cells, onclick, class } to make it a
     * link and to add a class to it. Every cell gets the title of its column as data-title,
     * which the theme shows as a label when it hides the header on a small screen. */
    fillTable(table, rows, empty) {
        const titles = Array.from(table.rows[0].cells, th => th.textContent || null);

        while (table.rows.length > 1)
            table.deleteRow(1);

        if (rows.length === 0) {
            table.appendChild(E('tr', { 'class': 'tr placeholder' }, [
                E('td', { 'class': 'td', 'colspan': table.rows[0].cells.length }, [
                    E('em', {}, [ empty ])
                ])
            ]));
            return;
        }

        for (const row of rows) {
            const cells = Array.isArray(row) ? row : row.cells;
            const extra = !Array.isArray(row) && row.class ? ' ' + row.class : '';
            const tr = E('tr', { 'class': 'tr' + extra },
                cells.map((cell, i) => E('td', { 'class': 'td', 'data-title': titles[i] },
                    [ cell ])));

            if (!Array.isArray(row) && row.onclick) {
                tr.classList.add('marmot-link');
                tr.addEventListener('click', row.onclick);
            }
            table.appendChild(tr);
        }
    },

    /* Fills the element @p el with the buttons to move between the pages of @p size items, for
     * the page that starts at @p offset of @p total items. @p goTo is called with the offset of
     * the page to show. @p el has the classes cbi-page-actions and marmot-pager. */
    fillPager(el, offset, total, size, goTo) {
        const last = Math.min(offset + size, total);

        el.replaceChildren(
            E('button', {
                'class': 'cbi-button',
                'disabled': offset > 0 ? null : true,
                'click': () => goTo(Math.max(0, offset - size))
            }, [ _('Previous') ]),
            E('span', { 'class': 'marmot-pager-range' }, [
                offset < total ? _('%d to %d of %d').format(offset + 1, last, total) : ''
            ]),
            E('button', {
                'class': 'cbi-button',
                'disabled': last < total ? null : true,
                'click': () => goTo(offset + size)
            }, [ _('Next') ]));
    }
});
