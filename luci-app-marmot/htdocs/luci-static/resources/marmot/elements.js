'use strict';
'require baseclass';
'require ui';

// The styles of the views, loaded once with the first view that needs this module.
if (!document.querySelector('link[href$="marmot/marmot.css"]'))
    document.head.appendChild(E('link', { 'rel': 'stylesheet',
        'href': L.resource('marmot/marmot.css') }));

return baseclass.extend({
    /* Shows @p text as a notification of the kind @p type, which is info, warning or danger. */
    notify(text, type) {
        ui.addNotification(null, E('p', {}, [ text ]), type);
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
     * text is never read as markup. A row may be given as { cells, onclick } to make it a link. */
    fillTable(table, rows, empty) {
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
            const tr = E('tr', { 'class': 'tr' },
                cells.map(cell => E('td', { 'class': 'td' }, [ cell ])));

            if (!Array.isArray(row) && row.onclick) {
                tr.classList.add('marmot-link');
                tr.addEventListener('click', row.onclick);
            }
            table.appendChild(tr);
        }
    },

    /* Fills the element @p el with the buttons to move between the pages of @p size items, for
     * the page that starts at @p offset of @p total items. @p goTo is called with the offset of
     * the page to show. */
    fillPager(el, offset, total, size, goTo) {
        const last = Math.min(offset + size, total);

        el.replaceChildren(
            E('button', {
                'class': 'cbi-button',
                'disabled': offset > 0 ? null : true,
                'click': () => goTo(Math.max(0, offset - size))
            }, [ _('Previous') ]),
            ' ',
            offset < total ? _('%d to %d of %d').format(offset + 1, last, total) : '',
            ' ',
            E('button', {
                'class': 'cbi-button',
                'disabled': last < total ? null : true,
                'click': () => goTo(offset + size)
            }, [ _('Next') ]));
    }
});
