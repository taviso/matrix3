import CspReport from '/include/cspreport.js'
import ViolationTracker from '/include/tracker.js'
import RequestServer from '/server.js'
import Rules from '/include/rules.js'
import { MessageTypes } from '/include/commands.js'
import Options from '/include/options.js'

// Tracker state is backed by chrome.storage.session so it survives MV3
// service worker idle unloads.
let tracker = new ViolationTracker();
let server = new RequestServer(tracker);

// Apply stored options on browser-start / install -- otherwise the saved
// defaultpolicy slider doesn't take effect until the sidepanel opens.
async function applyStoredOptions() {
    let options = await Options.get();
    let rules;
    if (options?.defaultpolicy === undefined)
        return;
    rules = new Rules();
    await rules.init();
    await rules.applyDefaultPolicy(options.defaultpolicy);
}

chrome.runtime.onStartup.addListener(applyStoredOptions);
chrome.runtime.onInstalled.addListener(async (details) => {
    if (details.reason === "update") {
        let rules = new Rules();
        await rules.replaceAllRules(null, null)
            .catch(e => console.error("service", "rule migration failed", e));
    }
    await applyStoredOptions();
});
Options.addUpdateListener(applyStoredOptions);

// Set a badge on the toolbar icon for the given tab. Skipped when the
// `badges` option is off so users can opt out of the visual clutter or
// if the sidepanel is already open.
async function setBadge(tabId, text, color) {
    let options = await Options.get();
    let contexts;
    if (!options?.badges)
        return;
    contexts = await chrome.runtime.getContexts({
        contextTypes: ["SIDE_PANEL"],
        tabIds: [tabId]
    }).catch(() => []);
    if (contexts?.length)
        return;
    chrome.action.setBadgeText({ text, tabId }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ color, tabId }).catch(() => {});
}

function clearBadge(tabId) {
    chrome.action.setBadgeText({ text: '', tabId }).catch(() => {});
}

// Track what security policy hosts request, and make it available to users.
chrome.webRequest.onHeadersReceived.addListener(async (details) => {
        let csp = details.responseHeaders.filter(hdr => hdr.name.toLowerCase() == "content-security-policy");

        console.debug("service", "onheadersreceived", details.tabId, details.url, details);

        // Ignore requests not associated with a tab, or not part of the active lifecycle (e.g. prerendering).
        if (details.tabId === -1 || details.documentLifecycle !== 'active')
            return;

        // handle mainframe navigations.
        if (details.type === "main_frame")
            await tracker.resetServerPolicy(details.tabId);

        // Track each policy header the server sends (splitting comma-combined
        // headers per W3C CSP3 §4.1); the tracker collects them in a Set so the
        // UI can display and analyze all of them.
        for (let hdr of csp) {
            for (let value of (hdr.value ?? "").split(",").map(v => v.trim()).filter(Boolean))
                await tracker.addServerPolicy(details.tabId, details.url, value);
        }

        // Update the UI if the main frame state reset or new policies were discovered.
        if (details.frameId === 0 || csp.length)
            chrome.runtime.sendMessage({
                command: MessageTypes.NOTIFY_UPDATE,
                   data: { id: details.tabId }
            }).catch(() => {});
    }, {
        types: [ "main_frame", "sub_frame", "object" ],
        urls: [ "<all_urls>" ]
    }, [ "responseHeaders" ]
);

// Report destination URLs used by matrix³'s static, dynamic, and session rules.
const kReportUrls = new Set([
    "wss://_matrix3.internal/csp-report",
    chrome.runtime.getURL("csp-report"),
]);

// Monitor for CSP violation reports.
// Reports to wss://_matrix3.internal/csp-report have type "websocket" because
// Chrome's ToWebRequestResourceType checks the wss:// scheme before kReport.
// Page JS cannot forge these: new WebSocket() is always a bodyless GET, and
// fetch/XHR/sendBeacon reject wss:// URLs.
chrome.webRequest.onBeforeRequest.addListener(async (details) => {
        let tabIds = [];

        if (!kReportUrls.has(details.url) || details.method !== "POST" || !details.requestBody)
            return;

        console.debug("service", "onbeforerequest", details.tabId, details);

        if (details.tabId !== -1) {
            // Drop reports from documents that no longer exist -- POSTs from the
            // previous page can still be in flight when the user reloads.
            if (await tracker.hasDocument(details.tabId, details.documentId))
                tabIds.push(details.tabId);
        } else {
            // ServiceWorker and SharedWorker reports arrive with tabId -1;
            // attribute them to any open tabs matching the worker's origin.
            tabIds = await tracker.findTabsForOrigin(details.initiator);
        }

        if (!tabIds.length)
            return;

        let report = new CspReport(details);
        for (let tabId of tabIds) {
            // Check if we're learning about a new violation.
            if (!await tracker.addTabViolation(tabId, report))
                continue;

            // Report new violations known by marking the icon.
            setBadge(tabId, "!", "#dc2626");

            // Update any listening sidepanel.
            chrome.runtime.sendMessage({
                command: MessageTypes.NOTIFY_UPDATE,
                   data: { id: tabId }
            }).catch(() => {});
        }

    }, {
        types: [ "csp_report", "websocket" ],
         urls: Array.from(kReportUrls)
    }, [ "requestBody" ]
);

// Chrome has no extension API to query if an origin has a Service Worker
// registered, so we infer it from network activity:
//   1. Requests made by a Service Worker (or by Chrome fetching/updating the
//      SW script itself) run outside any tab, so they have tabId === -1.
//   2. When a Service Worker intercepts a frame navigation via respondWith(),
//      the response comes from neither a network socket (no details.ip) nor
//      the browser's HTTP cache (details.fromCache is false).
chrome.webRequest.onCompleted.addListener(async (details) => {
        let origin;
        let tabIds = [];

        if (details.tabId === -1) {
            // Tabless request from a background worker or SW script update.
            origin = details.initiator;
        } else if (details.type === "main_frame" || details.type === "sub_frame") {
            // Frame response synthesized by Service Worker respondWith()
            // (neither a network socket nor the browser HTTP cache).
            if (!details.ip && !details.fromCache)
                origin = details.url;
        }

        if (!origin || !await tracker.addServiceWorker(origin))
            return;

        // Tabless worker requests aren't tied to a single tabId, so notify
        // any open tabs matching the worker's origin.
        if (details.tabId !== -1) {
            tabIds.push(details.tabId);
        } else {
            tabIds = await tracker.findTabsForOrigin(origin);
        }

        for (let id of tabIds) {
            chrome.runtime.sendMessage({
                command: MessageTypes.NOTIFY_UPDATE,
                   data: { id }
            }).catch(() => {});
        }
    }, {
        types: [ "main_frame", "sub_frame", "script", "xmlhttprequest" ],
         urls: [ "http://*/*", "https://*/*" ]
    }
);

// Record HTTP redirects so post-redirect CSP violations (where W3C CSP3 §5.3
// sets blocked-uri to the pre-redirect URL) can be resolved to the target URL.
chrome.webRequest.onBeforeRedirect.addListener(async (details) => {
    let tabIds = details.tabId !== -1
        ? [details.tabId]
        : await tracker.findTabsForOrigin(details.initiator);
    for (let tabId of tabIds)
        tracker.addRedirect(tabId, details.url, details.redirectUrl);
}, { urls: [ "http://*/*", "https://*/*" ] });

// Record each frame's documentId at commit time. resetTab clears them
// alongside everything else, so a top-frame navigation wipes the whole tree.
chrome.webNavigation.onCommitted.addListener((details) => {
    console.debug("service", "oncommitted", details.tabId, details);
    tracker.addDocument(details.tabId, details.documentId, details.url, details.parentDocumentId);
});

// Make the matrix button open the sidepanel.
chrome.sidePanel.setPanelBehavior({openPanelOnActionClick: true }).catch(console.error);

// Reset before the request so the CSP captured by onHeadersReceived survives.
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    console.debug("service", "onbeforenavigate", details.tabId, details);
    if (details.frameId !== 0)
        return;

    tracker.resetViolations(details.tabId);
    clearBadge(details.tabId);
});
chrome.webNavigation.onErrorOccurred.addListener((details) => {
    console.debug("service", "onerroroccurred", details.tabId, details);
    // An all-zero documentId means the navigation aborted before committing a new document.
    if (details.frameId !== 0 || parseInt(details.documentId, 16))
        return;

    tracker.abortNavigation(details.tabId);
});
chrome.tabs.onRemoved.addListener((tabId, removeInfo) => {
    console.debug("service", "onremoved", tabId, removeInfo);
    tracker.resetTab(tabId);
});
chrome.tabs.onReplaced.addListener((addedTabId, removedTabId) => {
    console.debug("service", "onreplaced", addedTabId, removedTabId);
    tracker.resetTab(removedTabId);
});
