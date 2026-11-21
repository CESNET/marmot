'use strict';
'require baseclass';

return baseclass.extend({
    /* Reads the table of vendors, which is null if it cannot be read. */
    load() {
        return fetch(L.resource('marmot/oui.json')).then(reply => reply.json())
            .catch(() => null);
    },

    /* Returns the name of the vendor of @p mac, or '' if it is not known. A randomized (locally
     * administered) address has none. */
    vendorOf(vendors, mac, randomized) {
        if (!vendors || randomized)
            return '';

        const index = vendors.p[mac.substring(0, 8).replace(/:/g, '').toLowerCase()];

        return index === undefined ? '' : vendors.v[index];
    }
});
