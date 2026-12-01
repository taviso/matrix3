import CspReport from '/include/cspreport.js'
import Help from '/include/help.js'
import Options from '/include/options.js'
import Policy from '/include/policy.js'
import * as psl from '/include/psl.js'

// Track sub-resource violations and surface them in the report panel, so
// the user can grant per-host permissions without navigating to each blocked
// origin and editing them one at a time.
const kMaxDomains = 128;
const kMaxHeaders = 128;
const kMaxRedirects = 128;
const kMaxSources = 1024;
const kMaxDocuments = 1024;
const kMaxWorkers = 1024;

// Tab violation and policy tracking.
class Tab {
    server = Object.create(null);
    policy = Object.create(null);
    documents = new Map();
    stale = new Map();
    redirects = new Map();

    // Chrome will suspend our service worker when idle, and we'll lose any
    // data we're tracking in memory. That's not a big problem, just a minor
    // UX issue - if a user refreshes the sidepanel after a suspend we will
    // have forgotten about older violations.
    // To avoid that, we can save the data to session storage when idle, then
    // restore it when we wake up. The problem is session storage is JSON based,
    // so we can't just store a Set object directly. These routines
    // serialize/unserialize our data to something that works.
    deserialize(data) {
        for (let [k, v] of Object.entries(data.server ?? {}))
            this.server[k] = new Set(v);
        for (let [domain, dirs] of Object.entries(data.policy ?? {})) {
            this.policy[domain] = Object.create(null);
            for (let [dir, srcs] of Object.entries(dirs))
                this.policy[domain][dir] = new Set(srcs);
        }
        // Chrome's SessionStorageManager::OnExtensionUnloaded clears session
        // storage on extension update or reload, so no legacy format migration is needed.
        this.documents = new Map(Object.entries(data.documents ?? {}));
        this.stale = new Map(Object.entries(data.stale ?? {}));
        return this;
    }

    serialize() {
        return {
            server: Object.fromEntries(
                Object.entries(this.server).map(([k, v]) => [k, Array.from(v)])
            ),
            policy: Object.fromEntries(
                Object.entries(this.policy).map(([domain, dirs]) => [
                    domain,
                    Object.fromEntries(
                        Object.entries(dirs).map(([dir, srcs]) => [dir, Array.from(srcs)])
                    ),
                ])
            ),
            documents: Object.fromEntries(this.documents),
            stale: Object.fromEntries(this.stale),
        };
    }
}

export default class ViolationTracker {
    #tabs;
    #workers;
    #state;
    #timer;

    constructor () {
        this.#tabs = new Map();
        this.#workers = new Set();
        this.#state = this.#loadState();
    }

    async #loadState() {
        let { tabs = {}, workers = [] } = await chrome.storage.session.get(["tabs", "workers"])
            .catch(e => (console.warn("tracker", "failed to load session state", e), {}));
        console.debug("tracker", `restoring ${Object.keys(tabs).length} tabs from session storage`, tabs);
        for (let [id, val] of Object.entries(tabs))
            this.#tabs.set(Number(id), new Tab().deserialize(val));
        for (let domain of workers)
            this.#workers.add(domain);
    }

    // MV3 service workers terminate after ~30s idle, so we backup our working
    // data to chrome.storage.session when we're idle. This data isn't critical
    // if something fails, it just means we might forget about an old violation.
    #syncSession = () => {
        let tabs = Object.fromEntries(
            Array.from(this.#tabs, ([id, tab]) => [id, tab.serialize()])
        );
        let workers = Array.from(this.#workers);
        console.debug("tracker", `saving ${Object.keys(tabs).length} tabs to session storage`, tabs);
        chrome.storage.session.set({ tabs, workers })
            .catch(e => console.warn("tracker", "failed to save session state", e));
    };

    // This clearTimeout/setTimeout is intended to wait until we're idle for 10s, then
    // save our state to session storage.
    #saveState() {
        clearTimeout(this.#timer);
        this.#timer = setTimeout(this.#syncSession, 10000);
    }

    #getOrCreateTab(tabId) {
        if (this.#tabs.has(tabId) == false) {
            this.#tabs.set(tabId, new Tab());
        }
        return this.#tabs.get(tabId);
    }

    async addTabViolation(tabId, report) {
        await this.#state;
        let tab = this.#getOrCreateTab(tabId);
        let policy = tab.policy;
        let blockedUrl = report.blocked;
        let docUrl = URL.parse(report.report["document-uri"]);

        // Per W3C CSP3 §5.3, when a request is blocked after a redirect,
        // blocked-uri in the report is the pre-redirect URL; follow any
        // redirects recorded by onBeforeRedirect (up to Fetch's 20-redirect
        // limit, net::URLRequest::kMaxRedirects) to find the blocked target.
        for (let i = 0; i < 20 && tab.redirects.has(blockedUrl?.href); i++)
            blockedUrl = URL.parse(tab.redirects.get(blockedUrl.href));

        let blocked = blockedUrl?.origin;

        // Local-scheme contexts (blob: workers, about:srcdoc frames, etc.)
        // report a bare scheme like "blob" or "about" as document-uri, so
        // fall back to the request initiator's origin or the owning document's
        // committed URL (for opaque origins like data: workers or sandboxed frames).
        if (!docUrl?.hostname)
            docUrl = report.initiator;
        if (!docUrl?.hostname)
            docUrl = URL.parse(tab.documents.get(report.documentId));
        if (!docUrl?.hostname)
            docUrl = URL.parse(tab.documents.get(report.parentDocumentId));

        if (!blockedUrl || !docUrl?.hostname)
            return false;

        let origin = docUrl.origin;

        // Normalize some sources
        if (blocked == "null") {
            // Opaque origins (inline, eval, data, blob, etc) have origin "null".
            // Map them back to their CSP source keywords using the protocol.
            blocked = CspReport.protocolSource(blockedUrl.protocol);
            if (blocked === undefined) {
                console.info("tracker", "unknown blocked pseudo-scheme", blockedUrl);
                return false;
            }
        } else if (blocked == origin) {
            blocked = "'self'";
        } else {
            // Collapse subdomains to a wildcard at the user's chosen scope. In
            // "host" scope getScopedDomain is a passthrough and the wildcard
            // branch below is a no-op.
            const u = new URL(blocked);
            const scoped = await psl.getScopedDomain(u.hostname);
            if (!scoped) {
                console.info("tracker", "rejecting blocked origin with invalid hostname", u.hostname);
                return false;
            }
            let hostpart = scoped;
            if (psl.getHostname(u.hostname) != scoped)
                hostpart = `*.${scoped}`;
            if (u.port)
                hostpart += `:${u.port}`;
            blocked = `${u.protocol}//${hostpart}`;
            if (!Help.isValidSource(blocked))
                blocked = u.protocol;
        }

        if (!Help.isValidSource(blocked)) {
            console.info("tracker", "rejecting invalid blocked source", blocked);
            return false;
        }

        // Bucket by the document's scope so the panel can find it with the
        // same key it puts in the dropdown.
        let domain = await psl.getScopedDomain(docUrl.hostname);
        if (!domain)
            return false;
        let groups = await Options.getGroups();

        // Drop if the tab or its violations were reset while we were awaiting.
        if (this.#tabs.get(tabId) !== tab || tab.policy !== policy)
            return false;

        // Cap tracked frame domains per tab so iframe spam cannot grow unbounded.
        if (!policy[domain] && Object.keys(policy).length >= kMaxDomains) {
            console.debug("tracker", "domain cap reached, dropping violation", tabId, domain);
            return false;
        }
        policy[domain] ??= Object.create(null);
        let sources = policy[domain][report.directive] ??= new Set();
        if (sources.has(blocked))
            return false;
        // Cap unique origins per directive and fold any overflow into the scheme.
        if (sources.size >= kMaxSources && blocked.includes("://")) {
            console.debug("tracker", "source cap reached", tabId, domain, report.directive, blocked);
            blocked = blockedUrl.protocol;
            if (sources.has(blocked))
                return false;
        }
        sources.add(blocked);
        this.#saveState();

        // Caller uses our return value to decide whether to badge and notify;
        // ignored origins are recorded silently.
        let ignored = groups?.Ignore?.[blocked];
        let dir = Policy.collapseDirective(report.directive);
        if (ignored?.includes(`!${dir}`))
            return true;
        if (ignored?.includes("default-src") || ignored?.includes(dir))
            return false;

        return true;
    }

    // Called from tabs.onRemoved / tabs.onReplaced; drop everything we know about the tab.
    async resetTab(tabId) {
        await this.#state;
        this.#tabs.delete(tabId);
        this.#saveState();
    }

    async resetViolations(tabId) {
        await this.#state;
        let tab = this.#getOrCreateTab(tabId);

        // Forget Service Workers for this tab's origins so the unregister
        // button doesn't stay enabled after the worker is gone. Keep any
        // origin another tab still has open, it may still be controlled.
        for (let origin of tab.documents.values()) {
            if (!this.#getTabsWithOrigin(origin).some(id => id !== tabId))
                this.#workers.delete(origin);
        }

        tab.policy = Object.create(null);
        // Remember old documentIds so late unload reports are dropped after reload.
        if (tab.documents.size)
            tab.stale = new Map(tab.documents);
        tab.documents.clear();
        tab.redirects.clear();
        this.#saveState();
    }

    async abortNavigation(tabId) {
        await this.#state;
        let tab = this.#tabs.get(tabId);
        if (!tab)
            return;
        for (let [id, origin] of tab.stale)
            tab.documents.set(id, origin);
        tab.stale.clear();
        this.#saveState();
    }

    async addRedirect(tabId, fromUrl, toUrl) {
        await this.#state;
        let from = URL.parse(fromUrl);
        let to = URL.parse(toUrl);
        if (tabId === -1 || !from || !to)
            return;

        // Blink's CSPStripURL strips #fragments from blocked-uri, whereas
        // details.url / details.redirectUrl in webRequest keep them.
        from.hash = "";
        to.hash = "";

        let redirects = this.#getOrCreateTab(tabId).redirects;
        if (redirects.size >= kMaxRedirects)
            redirects.delete(redirects.keys().next().value);
        redirects.set(from.href, to.href);
    }

    async resetServerPolicy(tabId) {
        await this.#state;
        let tab = this.#getOrCreateTab(tabId);
        tab.server = Object.create(null);
        this.#saveState();
    }

    // Track which documentIds are currently live for the tab (along with their
    // effective origin) so we can drop csp_reports from documents that no
    // longer exist and attribute opaque-origin reports back to their owner.
    async addDocument(tabId, documentId, url, parentDocumentId) {
        await this.#state;
        let tab = this.#getOrCreateTab(tabId);
        let docs = tab.documents;

        if (docs.size >= kMaxDocuments) {
            console.debug("tracker", "document cap reached, dropping document", tabId, documentId, url);
            return;
        }

        // A documentId already in stale means this page was restored from bfcache
        // (e.g. navigating back from a network error page that never committed);
        // clear stale so neither it nor its restored subframes are dropped.
        if (tab.stale.has(documentId))
            tab.stale.clear();

        // Local-scheme subframes (about:srcdoc, about:blank, data:) have an
        // opaque "null" origin, so inherit the parent document's origin.
        let origin = URL.parse(url)?.origin;
        if ((!origin || origin === "null") && docs.has(parentDocumentId))
            origin = docs.get(parentDocumentId);

        docs.set(documentId, origin ?? "null");
        this.#saveState();
    }

    // Reject stale documentIds from the previous page while allowing new documents before onCommitted.
    async hasDocument(tabId, documentId) {
        await this.#state;
        return !this.#tabs.get(tabId)?.stale.has(documentId);
    }

    // Return the ids of all tabs that have a committed document on origin.
    #getTabsWithOrigin(origin) {
        let matching = [];
        for (let [tabId, tab] of this.#tabs) {
            if (tab.documents.values().some(o => o === origin))
                matching.push(tabId);
        }
        return matching;
    }

    // Resolve tabless reports (ServiceWorker / SharedWorker, where tabId is -1)
    // to any open tabs that currently have a committed document on that origin.
    async findTabsForOrigin(origin) {
        await this.#state;
        if (!origin || origin === "null")
            return [];
        return this.#getTabsWithOrigin(origin);
    }

    async addServerPolicy(tabId, url, header) {
        await this.#state;
        let tab = this.#getOrCreateTab(tabId);
        let server = tab.server;
        let domain = await psl.getScopedDomain(URL.parse(url)?.hostname);
        if (!domain)
            return;
        if (this.#tabs.get(tabId) !== tab || tab.server !== server)
            return;

        // Cap tracked frame domains per tab so iframe spam cannot grow unbounded.
        if (!server[domain] && Object.keys(server).length >= kMaxDomains) {
            console.debug("tracker", "domain cap reached, dropping server policy", tabId, domain);
            return;
        }

        server[domain] ??= new Set();

        // Cap recorded server headers per domain in case subframes reload with unique nonces.
        if (server[domain].size >= kMaxHeaders) {
            console.debug("tracker", "header cap reached, dropping server policy", tabId, domain);
            return;
        }

        server[domain].add(header);
        this.#saveState();
    }

    async getServerPolicy(tabId, domain) {
        await this.#state;
        let tab = this.#tabs.get(tabId);
        return Array.from(tab?.server[domain] ?? []);
    }

    async getDirectives(tabId, domain) {
        await this.#state;
        let tab = this.#tabs.get(tabId);
        let bucket = tab?.policy[domain] ?? {};

        return Object.fromEntries(
            Object.entries(bucket).map(([key, value]) => [key, Array.from(value)])
        );
    }

    async addServiceWorker(url) {
        await this.#state;
        let u = URL.parse(url);
        if (u?.protocol !== "http:" && u?.protocol !== "https:")
            return false;
        if (!psl.getHostname(u.hostname))
            return false;
        if (this.#workers.has(u.origin))
            return false;
        if (this.#workers.size >= kMaxWorkers) {
            console.debug("tracker", "worker cap reached, evicting oldest worker", u.origin);
            this.#workers.delete(this.#workers.values().next().value);
        }
        this.#workers.add(u.origin);
        this.#saveState();
        return true;
    }

    async delServiceWorker(domain) {
        await this.#state;
        let removed = [];
        for (let origin of this.#workers) {
            let u = URL.parse(origin);
            if (u?.hostname && await psl.getScopedDomain(u.hostname) === domain) {
                this.#workers.delete(origin);
                removed.push(origin);
            }
        }
        if (removed.length)
            this.#saveState();
        return removed;
    }

    async getServiceWorkers() {
        await this.#state;
        let domains = new Set();
        for (let origin of this.#workers) {
            let u = URL.parse(origin);
            if (u?.hostname)
                domains.add(await psl.getScopedDomain(u.hostname));
        }
        return Array.from(domains);
    }

}

