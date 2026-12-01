import {
    test,
    expect,
    setDefaultPolicy,
    waitForPanelIdle,
    getOnloadBadges,
    getReportedViolations,
    getSourceCheckbox,
} from './fixtures.js';

test.describe('Server CSP, Additive Intersection, Cookies, & Response Headers', () => {
    test('Testbench Policy Builder and Server Suggested Policy (#accept, #merge, dirty state, passthrough)', async ({ serviceWorker, testbench, openPanel }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.reload();

        // Use the Testbench Policy Builder UI to construct a server CSP
        await testbench.locator('#builder-directive').selectOption('script-src');
        await testbench.locator('#builder-source').selectOption("'nonce-test-nonce'");
        await testbench.locator('#builder-append-btn').click();

        await testbench.locator('#builder-source').selectOption("'wasm-unsafe-eval'");
        await testbench.locator('#builder-append-btn').click();

        await testbench.locator('#builder-source').selectOption('__other__');
        await testbench.locator('#builder-custom').fill('https://cdn.jsdelivr.net/npm/d3/');
        await testbench.locator('#builder-append-btn').click();

        await testbench.locator('#builder-directive').selectOption('upgrade-insecure-requests');
        await testbench.locator('#builder-append-btn').click();

        await testbench.locator('#builder-directive').selectOption('report-uri');
        await testbench.locator('#builder-append-btn').click();

        await testbench.locator('form.csp-form button[type="submit"]').click();

        const report = await openPanel('report');
        const details = report.locator('div#serverpolicy details');
        await expect(details).toBeVisible();
        await details.locator('summary').click();

        // Passthrough textarea shows upgrade-insecure-requests but strips report-uri
        await expect(report.locator('textarea#servercsp')).toHaveText('upgrade-insecure-requests;');

        // Path suffix on https://cdn.jsdelivr.net/npm/d3/ was stripped to https://cdn.jsdelivr.net
        await expect(await getSourceCheckbox(report, 'https://cdn.jsdelivr.net', 'script-src', 'table#serversources').locator()).toBeChecked();

        // Merge adds server sources to existing First-Party selections (keeping style-src https:)
        await report.locator('button#merge').click();
        await expect(await getSourceCheckbox(report, 'https://cdn.jsdelivr.net', 'script-src').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'https:', 'style-src').locator()).toBeChecked();

        // Accept replaces selections with only the server policy (translating nonce -> 'unsafe-inline' + 'self')
        await report.locator('button#accept').click();
        await expect(await getSourceCheckbox(report, "'unsafe-inline'", 'script-src').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, "'wasm-unsafe-eval'", 'script-src').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, "'self'", 'script-src').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'https://cdn.jsdelivr.net', 'script-src').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'https:', 'style-src').locator()).not.toBeChecked();

        // Unchecking an advanced source imported via Accept ('wasm-unsafe-eval') must not make its row vanish mid-edit
        await getSourceCheckbox(report, "'wasm-unsafe-eval'", 'script-src').uncheck();
        await expect(report.locator('table#sources tbody th[title="\'wasm-unsafe-eval\'"]')).toBeVisible();
    });

    test('Additive CSP (operation: "append"): intersection with multiple & comma-combined server headers and nonce preservation', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        // 1. Server tightens matrix³ (Permissive mode 0 + 3 server CSP headers including a comma-combined header):
        //    - Header 1 allows script-src 'self' 'nonce-test-nonce' https://example.com
        //    - Header 2 (comma-combined) sets style-src 'self' 'unsafe-inline', img-src 'self' data:
        //    - Header 3 restricts script-src 'self' 'nonce-test-nonce'; connect-src 'none'; form-action 'self'; report-uri /report
        await setDefaultPolicy(serviceWorker, 0);
        const multiHeaderCsp = [
            "script-src 'self' 'nonce-test-nonce' https://example.com",
            "style-src 'self' 'unsafe-inline', img-src 'self' data:",
            "script-src 'self' 'nonce-test-nonce'; connect-src 'none'; form-action 'self'; report-uri /report",
        ].join('\n');

        await testbench.locator('#csp').fill(multiHeaderCsp);
        await testbench.locator('form.csp-form button[type="submit"]').click();

        const badges = await getOnloadBadges(testbench);
        // Allowed by intersection of all 3 server headers + matrix³ permissive:
        expect(badges['inline-auth']).toBe('Allowed'); // matches 'nonce-test-nonce'
        expect(badges['inline-style']).toBe('Allowed');
        expect(badges['img-self']).toBe('Allowed');
        expect(badges['img-data']).toBe('Allowed');

        // Blocked by intersection (Header 3 blocks ext-script, inline-plain, eval, wasm, fetch-self, fetch; Header 2 blocks ext-style, img-cross):
        expect(badges['inline-plain']).toBe('Blocked'); // lacks nonce="test-nonce"
        expect(badges['ext-script']).toBe('Blocked'); // allowed in Header 1 & matrix³, blocked by Header 3
        expect(badges['eval']).toBe('Blocked');
        expect(badges['wasm']).toBe('Blocked');
        expect(badges['ext-style']).toBe('Blocked');
        expect(badges['img-cross']).toBe('Blocked');
        expect(badges['fetch-self']).toBe('Blocked');
        expect(badges['fetch']).toBe('Blocked');

        const report = await openPanel('report');
        // Server-only CSP violations (reported to /report) are filtered by kReportUrls and must not pollute matrix³'s violation table
        expect(await getReportedViolations(report)).toEqual({});

        // Verify all 4 parsed server policies (from 3 headers, one comma-combined) populate #serversources and #servercsp
        const details = report.locator('div#serverpolicy details');
        await expect(details).toBeVisible();
        await details.locator('summary').click();

        await expect(report.locator('textarea#servercsp')).toHaveText("form-action 'self';");
        await expect(await getSourceCheckbox(report, "'self'", 'script-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, "'nonce-test-nonce'", 'script-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'https://example.com', 'script-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, "'self'", 'style-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'data:', 'img-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, "'none'", 'connect-src', 'table#serversources').locator()).toBeChecked();

        // 2. Under Strict mode (4), clicking Accept (#accept) overrides strict.json via the host (allow, append) rule pair,
        //    translating 'nonce-test-nonce' -> 'unsafe-inline' + 'self' in matrix³'s appended header while the server's
        //    header still enforces 'nonce-test-nonce' (allowing inline-auth while blocking inline-plain).
        await setDefaultPolicy(serviceWorker, 4);
        await report.locator('button#accept').click();
        await waitForPanelIdle(report);
        await testbench.reload();

        const badgesAfterAccept = await getOnloadBadges(testbench);
        expect(badgesAfterAccept['inline-auth']).toBe('Allowed');
        expect(badgesAfterAccept['inline-plain']).toBe('Blocked');
        expect(badgesAfterAccept['ext-script']).toBe('Blocked');
        expect(badgesAfterAccept['inline-style']).toBe('Allowed');
        expect(badgesAfterAccept['img-self']).toBe('Allowed');
        expect(badgesAfterAccept['img-data']).toBe('Allowed');
    });

    test('Malformed, duplicate, valueless, path-suffixed, and unusual Server CSP headers are handled safely', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);

        // Construct an unusual/malformed multi-header + comma-separated server CSP:
        // - Empty/whitespace segments and stray semicolons/commas
        // - Duplicate directive in same policy: font-src 'self'; font-src https://evil.example.com (second must be ignored per W3C CSP3)
        // - Valueless fetch directive: object-src; (equivalent to object-src 'none')
        // - Sub-directives: script-src-elem https://cdn.jsdelivr.net/npm/d3/+esm; style-src-attr 'unsafe-hashes'
        // - Path-suffixed host with port, wildcard subdomain, and wildcard port: connect-src https://api.example.com:8443/v1/users?active=1 https://*.example.com/assets/ https://ws.example.com:*/socket sub.example.com/dir/
        // - Nonsense schemes, malformed ports, invalid wildcards, credentials, relative paths, and weird Unicode/RTL/homograph codepoints
        // - Prototype-keys as unknown directives: __proto__ foo; constructor bar; toString baz
        // - Sandbox directive from server: sandbox allow-scripts allow-same-origin
        const rejectedSources = [
            // Nonsense / disallowed schemes
            'javascript://foo.com/%0aalert(1)',
            'data://foo.com/bar',
            'ftp://files.example.com/pub',
            'custom+scheme://foo.com/bar',
            'http:///empty-host.com/bar',
            '://missing-scheme.com/bar',
            // Malformed ports (named parameter syntax, empty, alphanumeric, double colon)
            'http://foo.com:wtf',
            'http://foo.com:wtf/bar',
            'https://foo.com:/bar',
            'https://foo.com:80a/bar',
            'https://foo.com:*80/bar',
            'https://foo.com:80:80/bar',
            'foo.com:wtf/bar',
            // Invalid wildcard placements & relative path tricks
            'https://*.*.example.com/path',
            'https://**.example.com/path',
            'https://sub.*.example.com/path',
            'https://*example.com/path',
            '*.*.example.com/path',
            '/relative.example.com/bar',
            '//schemeless.example.com/bar',
            // Credentials, query/hash without slash, IPv6 literal, bogus keywords
            'https://user:pass@example.com/path',
            'https://example.com?query=1',
            'https://example.com#hash',
            'http://[::1]/path',
            "'bogus-kw'",
            "'SELF'",
            '???',
            // RTL overrides (U+202E), zero-width space (U+200B), Cyrillic homograph (U+0430), C1/DEL control chars (U+0085, U+007F)
            'https://\u202eexample.com/path',
            'https://ex\u202eample.com',
            '\u202esub.example.com/path',
            'https://exam\u200bple.com/path',
            'https://\u0430pple.com/path',
            'https://example.com\u0085/path',
            'https://ex\u007fample.com/path',
        ];
        const weirdCsp = [
            " , ;;; font-src 'self'; font-src https://evil.example.com; object-src; ;;; ",
            "script-src 'self' 'nonce-test-nonce'; script-src-elem https://cdn.jsdelivr.net/npm/d3/+esm; style-src-attr 'unsafe-hashes'",
            `connect-src https://api.example.com:8443/v1/users?active=1 https://*.example.com/assets/ https://ws.example.com:*/socket sub.example.com/dir/; media-src 'self' ${rejectedSources.join(' ')}`,
            "__proto__ foo; constructor bar; toString baz; sandbox allow-scripts allow-same-origin; report-to endpoint-1",
        ].join('\n');

        await testbench.locator('#csp').fill(weirdCsp);
        await testbench.locator('form.csp-form button[type="submit"]').click();

        const report = await openPanel('report');
        const details = report.locator('div#serverpolicy details');
        await expect(details).toBeVisible();
        await details.locator('summary').click();

        // 1. First font-src ('self') is honored; duplicate font-src (https://evil.example.com) is ignored
        await expect(await getSourceCheckbox(report, "'self'", 'font-src', 'table#serversources').locator()).toBeChecked();
        await expect(report.locator('table#serversources tbody tr th[title="https://evil.example.com"]')).toHaveCount(0);

        // 2. Valueless object-src; is treated as 'none' (and reveals advanced column)
        await expect(await getSourceCheckbox(report, "'none'", 'object-src', 'table#serversources').locator()).toBeChecked();

        // 3. Sub-directives collapse into script-src and style-src, and path suffixes are stripped
        await expect(await getSourceCheckbox(report, 'https://cdn.jsdelivr.net', 'script-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, "'unsafe-hashes'", 'style-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'https://api.example.com:8443', 'connect-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'https://*.example.com', 'connect-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'https://ws.example.com:*', 'connect-src', 'table#serversources').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'sub.example.com', 'connect-src', 'table#serversources').locator()).toBeChecked();

        // 4. Valid media-src 'self' survives alongside all hostile/malformed/RTL/homograph tokens,
        //    and the entire #serversources table contains ONLY the expected valid source rows.
        await expect(await getSourceCheckbox(report, "'self'", 'media-src', 'table#serversources').locator()).toBeChecked();
        const serverRowTitles = await report
            .locator('table#serversources tbody tr th')
            .evaluateAll((ths) => ths.map((th) => th.title));
        expect(serverRowTitles).toEqual([
            "'none'",
            "'self'",
            "'unsafe-hashes'",
            'https://*.example.com',
            'https://api.example.com:8443',
            'https://cdn.jsdelivr.net',
            'https://ws.example.com:*',
            'sub.example.com',
            "'nonce-test-nonce'",
        ]);

        // 5. Object.prototype keys (__proto__, constructor, toString) do not throw or pollute Object.prototype,
        //    and report-to is stripped from passthrough
        const serverCspText = await report.locator('textarea#servercsp').textContent();
        expect(serverCspText).toContain('__proto__ foo;');
        expect(serverCspText).toContain('constructor bar;');
        expect(serverCspText).toContain('tostring baz;');
        expect(serverCspText).not.toContain('report-to');

        // 6. Clicking #accept applies the server's sandbox flags (allow-scripts, allow-same-origin) into table#sandbox
        await report.locator('button#accept').click();
        await waitForPanelIdle(report);
        await expect(report.locator('input#sandbox-enabled')).toBeChecked();
        await expect(report.locator('input#allow-scripts')).toBeChecked();
        await expect(report.locator('input#allow-same-origin')).toBeChecked();
        await expect(report.locator('input#allow-forms')).not.toBeChecked();
    });

    test('Cookies and sandbox interaction: pre-existing cookies, document.cookie, subresource fetch/img, form GET/POST, and allow-same-origin restoration', async ({
        context,
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await context.clearCookies();

        // 1. Mode 1 (First Party, no sandbox): set JS and HTTP cookies before enabling sandbox
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/reset');

        const preSandbox = await testbench.evaluate(async () => {
            document.cookie = 'js_pre=1; Path=/';
            await fetch('/cookie-echo?set=1');
            const echo = await (await fetch('/cookie-echo')).json();
            return {
                origin: window.origin,
                docCookie: document.cookie,
                fetchCookie: echo.cookie,
            };
        });

        expect(preSandbox.origin).toBe('http://127.0.0.1:8123');
        expect(preSandbox.docCookie).toContain('js_pre=1');
        expect(preSandbox.docCookie).toContain('http_default=1');
        expect(preSandbox.docCookie).toContain('http_lax=1');
        expect(preSandbox.docCookie).toContain('http_strict=1');
        expect(preSandbox.docCookie).not.toContain('http_only=1'); // HttpOnly hidden from document.cookie
        for (const c of ['js_pre=1', 'http_default=1', 'http_lax=1', 'http_strict=1', 'http_only=1']) {
            expect(preSandbox.fetchCookie).toContain(c);
        }

        // 2. Switch to Mode 2 (Sandbox + Scripts / sandbox-lite: `sandbox allow-scripts allow-forms`, NO allow-same-origin)
        await setDefaultPolicy(serviceWorker, 2);
        await testbench.reload();

        // Pre-existing cookies are NOT deleted from the browser's cookie jar
        const jarInSandbox = await context.cookies('http://127.0.0.1:8123/');
        expect(jarInSandbox.map((c) => c.name).sort()).toEqual([
            'http_default',
            'http_lax',
            'http_only',
            'http_strict',
            'js_pre',
        ]);

        // Inspect how sandbox-lite (opaque origin "null") interacts with every cookie mechanism
        const inSandboxLite = await testbench.evaluate(async () => {
            let readError = null;
            let writeError = null;
            let storageError = null;

            try {
                void document.cookie;
            } catch (e) {
                readError = e.name;
            }
            try {
                document.cookie = 'js_sandbox=1; Path=/';
            } catch (e) {
                writeError = e.name;
            }
            try {
                void localStorage.length;
            } catch (e) {
                storageError = e.name;
            }

            // (a) Standard same-path fetch('/cookie-echo') without CORS headers fails outright with TypeError
            //     because window.origin is "null" (opaque), making same-host fetch() a cross-origin request!
            let nonCorsFetchFailed = false;
            try {
                await fetch('/cookie-echo?record=1');
            } catch {
                nonCorsFetchFailed = true;
            }

            // (b) Even when the server allows Origin: null (?cors=1), default fetch() (credentials: 'same-origin')
            //     treats /cookie-echo as cross-origin relative to "null" -> no cookies sent, Set-Cookie ignored!
            const sameOriginFetch = await (
                await fetch('/cookie-echo?cors=1&set_from_sub=blocked_in_sandbox')
            ).json();

            // (c) fetch('/cookie-echo?cors=1', { credentials: 'include' }):
            //     Even with credentials: 'include' + CORS, the sandboxed document's SiteForCookies is opaque,
            //     so SameSite=Lax (and default) and SameSite=Strict cookies are withheld.
            const includeFetch = await (
                await fetch('/cookie-echo?cors=1', { credentials: 'include' })
            ).json();

            // (d) Declarative subresource (<img src="/cookie-echo?record=1">):
            //     Also governed by the document's opaque SiteForCookies -> SameSite=Lax/Strict withheld.
            await new Promise((resolve) => {
                const img = new Image();
                img.onload = img.onerror = resolve;
                img.src = `/cookie-echo?record=1&t=${Date.now()}`;
            });
            const afterImg = await (await fetch('/cookie-echo?cors=1')).json();

            return {
                origin: window.origin,
                readError,
                writeError,
                storageError,
                nonCorsFetchFailed,
                lastNavCookie: sameOriginFetch.last_nav_cookie,
                sameOriginFetchCookie: sameOriginFetch.cookie,
                includeFetchCookie: includeFetch.cookie,
                imgSubresourceCookie: afterImg.last_subresource_cookie,
            };
        });

        expect(inSandboxLite.origin).toBe('null');
        // document.cookie (both read and write) and localStorage throw SecurityError in sandbox-lite
        expect(inSandboxLite.readError).toBe('SecurityError');
        expect(inSandboxLite.writeError).toBe('SecurityError');
        expect(inSandboxLite.storageError).toBe('SecurityError');
        expect(inSandboxLite.nonCorsFetchFailed).toBe(true);

        // Subtle HTTP detail: the initial top-level GET / navigation request itself goes out *before* the
        // response's `Content-Security-Policy: sandbox` header is applied, so top-level GET / still sent the cookies:
        for (const c of ['js_pre=1', 'http_default=1', 'http_lax=1', 'http_strict=1', 'http_only=1']) {
            expect(inSandboxLite.lastNavCookie).toContain(c);
        }

        // Once the sandboxed document commits (origin "null"), subresource requests (fetch, credentials: 'include', <img>)
        // cannot send any of the cookies, nor can subresource responses set cookies:
        expect(inSandboxLite.sameOriginFetchCookie).toBe('');
        expect(inSandboxLite.includeFetchCookie).toBe('');
        expect(inSandboxLite.imgSubresourceCookie).toBe('');
        const jarAfterSubSet = await context.cookies('http://127.0.0.1:8123/');
        expect(jarAfterSubSet.map((c) => c.name)).not.toContain('sub_cookie');

        // Form submissions (allowed by `allow-forms` in sandbox-lite):
        // Because the form's initiator origin is opaque ("null"), Chromium treats the navigation as cross-site:
        // - Top-level <form method="POST"> withholds BOTH SameSite=Strict (`http_strict=1`) and explicit SameSite=Lax (`http_lax=1`)!
        //   (Cookies without an explicit SameSite attribute fall under Chromium's 2-minute Lax-allowing-unsafe grace window for top-level POST.)
        await testbench.evaluate(() => {
            const form = document.createElement('form');
            form.method = 'POST';
            form.action = '/cookie-echo';
            document.body.appendChild(form);
            form.submit();
        });
        await testbench.waitForURL('**/cookie-echo');
        const formPostResult = JSON.parse(await testbench.locator('body').innerText());
        expect(formPostResult.method).toBe('POST');
        expect(formPostResult.cookie).not.toContain('http_strict=1');
        expect(formPostResult.cookie).not.toContain('http_lax=1');

        // - Top-level <form method="GET"> from the sandboxed document is a cross-site top-level GET navigation,
        //   so SameSite=Strict (`http_strict=1`) is withheld while SameSite=Lax / default cookies ARE sent!
        await testbench.goto('http://127.0.0.1:8123/');
        await testbench.evaluate(() => {
            const form = document.createElement('form');
            form.method = 'GET';
            form.action = '/cookie-echo';
            document.body.appendChild(form);
            form.submit();
        });
        await testbench.waitForURL('**/cookie-echo*');
        const formGetResult = JSON.parse(await testbench.locator('body').innerText());
        expect(formGetResult.method).toBe('GET');
        expect(formGetResult.cookie).not.toContain('http_strict=1');
        for (const c of ['js_pre=1', 'http_default=1', 'http_lax=1', 'http_only=1']) {
            expect(formGetResult.cookie).toContain(c);
        }

        // 3. Enable `allow-same-origin` in the Report panel and verify ALL pre-existing cookies and cookie APIs work again!
        await testbench.goto('http://127.0.0.1:8123/');
        const report = await openPanel('report');
        await expect(report.locator('input#sandbox-enabled')).toBeChecked();
        await expect(report.locator('input#allow-scripts')).toBeChecked();
        await expect(report.locator('input#allow-forms')).toBeChecked();
        await expect(report.locator('input#allow-same-origin')).not.toBeChecked();

        await report.locator('input#allow-same-origin').check();
        await waitForPanelIdle(report);
        await testbench.reload();

        const withSameOrigin = await testbench.evaluate(async () => {
            const docCookieBeforeWrite = document.cookie;
            document.cookie = 'js_post=1; Path=/';
            const fetchEcho = await (await fetch('/cookie-echo?set_from_sub=allowed_now')).json();

            await new Promise((resolve) => {
                const img = new Image();
                img.onload = img.onerror = resolve;
                img.src = `/cookie-echo?record=1&t=${Date.now()}`;
            });
            const afterImg = await (await fetch('/cookie-echo')).json();

            // Verify other sandbox restrictions (like blocking window.open without allow-popups) remain active
            const popupResult = window.open('about:blank');

            return {
                origin: window.origin,
                docCookieBeforeWrite,
                docCookieAfterWrite: document.cookie,
                fetchCookie: fetchEcho.cookie,
                afterSubSetCookie: afterImg.cookie,
                imgSubresourceCookie: afterImg.last_subresource_cookie,
                popupBlocked: popupResult === null,
            };
        });

        expect(withSameOrigin.origin).toBe('http://127.0.0.1:8123');
        // Pre-existing cookies work immediately in document.cookie without needing to be re-set
        for (const c of ['js_pre=1', 'http_default=1', 'http_lax=1', 'http_strict=1']) {
            expect(withSameOrigin.docCookieBeforeWrite).toContain(c);
        }
        // Writing new cookies via document.cookie works
        expect(withSameOrigin.docCookieAfterWrite).toContain('js_post=1');
        // Same-origin fetch() and <img> subresources send all cookies (including SameSite=Strict and HttpOnly)
        for (const c of ['js_pre=1', 'js_post=1', 'http_default=1', 'http_lax=1', 'http_strict=1', 'http_only=1']) {
            expect(withSameOrigin.fetchCookie).toContain(c);
            expect(withSameOrigin.imgSubresourceCookie).toContain(c);
        }
        // Subresource Set-Cookie responses are accepted and stored again
        expect(withSameOrigin.afterSubSetCookie).toContain('sub_cookie=allowed_now');
        // Other sandbox restrictions (popups) are still enforced
        expect(withSameOrigin.popupBlocked).toBe(true);

        // And <form method="POST"> now sends all cookies (including SameSite=Strict) as a same-site request!
        await testbench.evaluate(() => {
            const form = document.createElement('form');
            form.method = 'POST';
            form.action = '/cookie-echo';
            document.body.appendChild(form);
            form.submit();
        });
        await testbench.waitForURL('**/cookie-echo');
        const formPostWithSameOrigin = JSON.parse(await testbench.locator('body').innerText());
        for (const c of [
            'js_pre=1',
            'js_post=1',
            'http_default=1',
            'http_lax=1',
            'http_strict=1',
            'http_only=1',
            'sub_cookie=allowed_now',
        ]) {
            expect(formPostWithSameOrigin.cookie).toContain(c);
        }

        // 4. Mode 3 (Sandbox: `sandbox` with no scripts) without vs. with `allow-same-origin`:
        //    Verify declarative subresources (/dot.png) withhold cookies without allow-same-origin,
        //    and send all cookies again when allow-same-origin is enabled (even with allow-scripts still off).
        await testbench.goto('http://127.0.0.1:8123/');
        await report.locator('button#abandon').click();
        await waitForPanelIdle(report);

        await setDefaultPolicy(serviceWorker, 3);
        await testbench.reload();

        const mode3WithoutSameOrigin = await report.evaluate(async () => {
            return (await fetch('http://127.0.0.1:8123/cookie-echo')).json();
        });
        // Top-level GET / sent cookies, but declarative subresource (/dot.png) sent none:
        expect(mode3WithoutSameOrigin.last_nav_cookie).toContain('http_strict=1');
        expect(mode3WithoutSameOrigin.last_subresource_cookie).toBe('');

        // Enable ONLY `allow-same-origin` (leaving `allow-scripts` unchecked) and reload:
        await expect(report.locator('input#sandbox-enabled')).toBeChecked();
        await expect(report.locator('input#allow-scripts')).not.toBeChecked();
        await report.locator('input#allow-same-origin').check();
        await waitForPanelIdle(report);
        await testbench.reload();

        const mode3WithSameOrigin = await report.evaluate(async () => {
            return (await fetch('http://127.0.0.1:8123/cookie-echo')).json();
        });
        for (const c of ['js_pre=1', 'js_post=1', 'http_default=1', 'http_lax=1', 'http_strict=1', 'http_only=1']) {
            expect(mode3WithSameOrigin.last_subresource_cookie).toContain(c);
        }
        // And scripts are still blocked on the page (#onload-summary remains at its initial static HTML text "23 Probes")
        await expect(testbench.locator('#onload-summary')).toHaveText('23 Probes');

        // Clean up cookies and session rule
        await report.locator('button#abandon').click();
        await waitForPanelIdle(report);
        await context.clearCookies();
    });

    test('HTTP Link preload/modulepreload headers, X-Frame-Options preservation, <meta http-equiv="Content-Security-Policy">, Refresh, and <iframe credentialless>', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/reset');

        // 1. HTTP `Link:` response headers (`rel=preload; as=script`, `rel=modulepreload`, `rel=preload; as=fetch`)
        //    via both repeated `hdr=...&value=...` and indexed `hdr[1]=...&value[1]=...` query parameters:
        //    In Blink (`PreloadHelper::LoadLinksFromHeader`), resource-loading `Link` headers execute at
        //    `kDocumentAfterCommitWithoutViewport` after the document's `PolicyContainer` (including matrix³'s
        //    appended CSP) is committed, so cross-origin Link header preloads are blocked and reported.
        await testbench.evaluate(async () => {
            await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                const params = new URLSearchParams();
                params.append('hdr', 'Link');
                params.append('value', '<https://link-preload.example.net/app.js>; rel=preload; as=script');
                params.append('hdr[1]', 'Link');
                params.append('value[1]', '<https://link-module.example.org/mod.js>; rel=modulepreload');
                params.append('hdr[2]', 'Link');
                params.append('value[2]', '<https://link-fetch.example.com/data.json>; rel=preload; as=fetch; crossorigin');
                params.append('t', String(Date.now()));
                ifr.onload = resolve;
                ifr.src = `/frame.html?${params.toString()}`;
                document.body.appendChild(ifr);
            });

            // Also verify a sandboxed (<iframe sandbox>) subframe with an HTTP Link: preload header
            await new Promise((resolve) => {
                const sandboxed = document.createElement('iframe');
                sandboxed.sandbox = '';
                const params = new URLSearchParams();
                params.append('hdr', 'Link');
                params.append('value', '<https://link-sandboxed.example.gov/app.js>; rel=preload; as=script');
                params.append('t', String(Date.now()));
                sandboxed.onload = resolve;
                sandboxed.src = `/frame.html?${params.toString()}`;
                document.body.appendChild(sandboxed);
            });
        });

        const report = await openPanel('report');
        await expect(await getSourceCheckbox(report, 'https://*.example.net', 'script-src').locator()).toHaveClass(/violation/);
        await expect(await getSourceCheckbox(report, 'https://*.example.org', 'script-src').locator()).toHaveClass(/violation/);
        await expect(await getSourceCheckbox(report, 'https://*.example.com', 'connect-src').locator()).toHaveClass(/violation/);
        await expect(await getSourceCheckbox(report, 'https://*.example.gov', 'script-src').locator()).toHaveClass(/violation/);

        // 2. Interactive Header Builder UI (`#header-builder-name`, `#header-builder-value`, custom "Other…", `#headers`)
        //    and `X-Frame-Options: DENY` preservation (`AncestorThrottle::EvaluateXFrameOptions`):
        //    In Chromium (`ancestor_throttle.cc`), any enforced `Content-Security-Policy` header with a
        //    `frame-ancestors` directive causes Chromium to ignore `X-Frame-Options`.
        //    Verify that even if a server sends `frame-ancestors *` and the user clicks Accept (#accept),
        //    `Policy.sanitizeForAppend()` strips `frame-ancestors` from matrix³'s appended dNR rule so
        //    a response with `X-Frame-Options: DENY` (`/frame.html?hdr=X-Frame-Options&value=DENY`) is still blocked!
        await testbench.locator('#csp').fill("default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors *");
        await testbench.locator('#header-builder-name').selectOption('Link');
        await testbench.locator('#header-builder-value').selectOption('__other__');
        await testbench.locator('#header-builder-custom-value').fill('<https://hdr-builder.example.edu/preload.js>; rel=preload; as=script');
        await testbench.locator('#header-builder-append-btn').click();
        await testbench.locator('#header-builder-name').selectOption('__other__');
        await testbench.locator('#header-builder-custom-name').fill('X-Testbench-Custom');
        await testbench.locator('#header-builder-custom-value').fill('enabled');
        await testbench.locator('#header-builder-append-btn').click();
        await testbench.locator('form.csp-form button[type="submit"]').click();

        await expect(await getSourceCheckbox(report, 'https://*.example.edu', 'script-src').locator()).toHaveClass(/violation/);

        const details = report.locator('div#serverpolicy details');
        await expect(details).toBeVisible();
        await details.locator('summary').click();
        await report.locator('button#accept').click();
        await waitForPanelIdle(report);

        const xfoBlocked = await testbench.evaluate(async () => {
            return await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                ifr.onload = () => resolve(ifr.contentDocument === null);
                ifr.src = `/frame.html?hdr=X-Frame-Options&value=DENY&t=${Date.now()}`;
                document.body.appendChild(ifr);
            });
        });
        expect(xfoBlocked).toBe(true);

        await report.locator('button#abandon').click();
        await waitForPanelIdle(report);

        // 3. `<meta http-equiv="Content-Security-Policy">` (`HttpEquiv::ProcessHttpEquivContentSecurityPolicy`):
        //    - A permissive `<meta http-equiv="Content-Security-Policy" content="default-src * data: blob: 'unsafe-inline' 'unsafe-eval'">`
        //      cannot loosen matrix³'s HTTP response CSP (nor in a child `about:blank` frame that inherits the parent's PolicyContainer).
        //    - A restrictive `<meta http-equiv="Content-Security-Policy" content="connect-src 'none'">` tightens the frame additively.
        const metaCspResults = await testbench.evaluate(async () => {
            // (a) Permissive <meta http-equiv="Content-Security-Policy"> trying to allow cross-origin connect-src *
            const permissiveMetaBypass = await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                const onMsg = (e) => {
                    if (e.source === ifr.contentWindow && e.data?.type === 'meta-csp-bypass') {
                        window.removeEventListener('message', onMsg);
                        resolve(e.data);
                    }
                };
                window.addEventListener('message', onMsg);
                ifr.srcdoc = `<!doctype html><html><head>
                    <meta http-equiv="Content-Security-Policy" content="default-src * data: blob: 'unsafe-inline' 'unsafe-eval'">
                </head><body><script>
                    (async () => {
                        let directFetch = 'allowed';
                        try {
                            await fetch('https://meta-bypass.invalid/');
                        } catch {
                            directFetch = 'blocked';
                        }
                        // Also test a child about:blank iframe created after the <meta> policy was added to PolicyContainer
                        const child = document.createElement('iframe');
                        document.body.appendChild(child);
                        let childFetch = 'allowed';
                        try {
                            await child.contentWindow.fetch('https://meta-child-bypass.invalid/');
                        } catch {
                            childFetch = 'blocked';
                        }
                        parent.postMessage({ type: 'meta-csp-bypass', directFetch, childFetch }, '*');
                    })();
                <\/script></body></html>`;
                document.body.appendChild(ifr);
            });

            // (b) Restrictive <meta http-equiv="Content-Security-Policy" content="connect-src 'none'"> blocks same-origin /dot.png
            const restrictiveMetaTighten = await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                const onMsg = (e) => {
                    if (e.source === ifr.contentWindow && e.data?.type === 'meta-csp-tighten') {
                        window.removeEventListener('message', onMsg);
                        resolve(e.data.status);
                    }
                };
                window.addEventListener('message', onMsg);
                ifr.srcdoc = `<!doctype html><html><head>
                    <meta http-equiv="Content-Security-Policy" content="connect-src 'none'">
                </head><body><script>
                    fetch('/dot.png')
                        .then(() => parent.postMessage({ type: 'meta-csp-tighten', status: 'allowed' }, '*'))
                        .catch(() => parent.postMessage({ type: 'meta-csp-tighten', status: 'blocked' }, '*'));
                <\/script></body></html>`;
                document.body.appendChild(ifr);
            });

            return { permissiveMetaBypass, restrictiveMetaTighten };
        });

        expect(metaCspResults).toEqual({
            permissiveMetaBypass: {
                type: 'meta-csp-bypass',
                directFetch: 'blocked',
                childFetch: 'blocked',
            },
            restrictiveMetaTighten: 'blocked',
        });

        // 4. `<iframe credentialless>` (`commit_params_->is_credentialless`):
        //    Verify an `<iframe credentialless>` subframe still receives matrix³'s appended CSP and blocks/reports violations.
        const credentiallessResult = await testbench.evaluate(async () => {
            return await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                ifr.credentialless = true;
                const onMsg = (e) => {
                    if (e.source === ifr.contentWindow && e.data?.type === 'matrix3-frame' && 'fetch' in e.data) {
                        window.removeEventListener('message', onMsg);
                        resolve({
                            credentialless: ifr.credentialless,
                            fetch: e.data.fetch,
                        });
                    }
                };
                window.addEventListener('message', onMsg);
                ifr.src = `/frame.html?fetch=1&t=${Date.now()}`;
                document.body.appendChild(ifr);
            });
        });
        expect(credentiallessResult).toEqual({
            credentialless: true,
            fetch: 'blocked',
        });

        // 5. `Refresh:` HTTP response header & `<meta http-equiv="refresh">` (`Document::MaybeHandleHttpRefresh`):
        //    - `Refresh: 0; url=javascript:...` HTTP header and `<meta http-equiv="refresh" content="0; url=javascript:...">`
        //      are refused by Chromium and never execute JS.
        //    - Under Mode 3 (Sandbox: `Content-Security-Policy: sandbox` without `allow-scripts`),
        //      `<meta http-equiv="refresh" content="0; url=/frame.html">` is blocked by `WebSandboxFlags::kAutomaticFeatures`.
        const jsRefreshBlocked = await testbench.evaluate(async () => {
            return await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                ifr.onload = () => {
                    setTimeout(() => {
                        resolve(Boolean(ifr.contentWindow?.__jsRefreshExecuted));
                    }, 150);
                };
                ifr.src = `/frame.html?hdr=Refresh&value=${encodeURIComponent('0; url=javascript:window.__jsRefreshExecuted=true')}&t=${Date.now()}`;
                document.body.appendChild(ifr);
            });
        });
        expect(jsRefreshBlocked).toBe(false);

        // 6. `Speculation-Rules:` HTTP response header (`DocumentSpeculationRules::From` / crbug.com/590725419):
        //    Unlike `<script type="speculationrules">`, the `Speculation-Rules` HTTP header is not governed by
        //    any CSP directive (even `default-src 'none'` or `sandbox`) and can evaluate arbitrary CSS selectors
        //    (`where: { selector_matches: ... }`) to trigger prefetches. Verify rule 3 in `base.json` strips
        //    `Speculation-Rules` from responses so no prefetch is triggered.
        await setDefaultPolicy(serviceWorker, 4); // Strict (`default-src 'none'`)
        await testbench.goto('http://127.0.0.1:8123/reset');
        const specRulesPrefetches = [];
        const onSpecRequest = (req) => {
            if (req.url().includes('/frame.html?spec_prefetch=')) {
                specRulesPrefetches.push({
                    url: req.url(),
                    secPurpose: req.headers()['sec-purpose'] ?? '',
                });
            }
        };
        testbench.on('request', onSpecRequest);
        try {
            const specRuleJson = JSON.stringify({
                prefetch: [
                    {
                        source: 'document',
                        where: { selector_matches: 'a[href*="spec_prefetch"]' },
                        eagerness: 'immediate',
                    },
                    {
                        source: 'list',
                        urls: ['/frame.html?spec_prefetch=list'],
                        eagerness: 'immediate',
                    },
                ],
            });
            const specHeaderVal = `"data:application/speculationrules+json;base64,${Buffer.from(specRuleJson).toString('base64')}"`;
            await testbench.goto(
                `http://127.0.0.1:8123/?hdr=Speculation-Rules&value=${encodeURIComponent(specHeaderVal)}`
            );
            await testbench.waitForTimeout(300);
            expect(specRulesPrefetches).toEqual([]);
        } finally {
            testbench.off('request', onSpecRequest);
        }

        await setDefaultPolicy(serviceWorker, 3);
        await testbench.goto('http://127.0.0.1:8123/reset');
        await testbench.evaluate(() => {
            const ifr = document.createElement('iframe');
            ifr.id = 'sandbox-meta-refresh-probe';
            ifr.srcdoc = `<!doctype html><html><head>
                <meta http-equiv="refresh" content="0; url=/frame.html?meta_refresh_escaped=1">
            </head><body>sandboxed meta refresh</body></html>`;
            document.body.appendChild(ifr);
        });
        await testbench.waitForTimeout(300);
        // Under Mode 3 (CSP `sandbox`), `<meta http-equiv="refresh">` is blocked by kAutomaticFeatures
        // (so no frame ever navigates to `/frame.html?meta_refresh_escaped=1`).
        const escapedFrames = testbench.frames().filter((f) => f.url().includes('meta_refresh_escaped=1'));
        expect(escapedFrames).toHaveLength(0);
    });

    test('2. server script-src-attr \'none\' / style-src-attr \'none\' does not check \'none\' in script-src / style-src or disable scripts/styles on Merge', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/reset');

        await testbench
            .locator('#csp')
            .fill(
                "script-src 'self' https://cdn.jsdelivr.net; script-src-attr 'none'; style-src-attr 'none'; fake-attr https://evil.example.com; img-src-attr https://evil2.example.com"
            );
        await testbench.locator('form.csp-form button[type="submit"]').click();

        const report = await openPanel('report');
        const details = report.locator('div#serverpolicy details');
        await expect(details).toBeVisible();
        await details.locator('summary').click();

        // In #serversources, 'self' and 'https://cdn.jsdelivr.net' are checked in script-src,
        // 'none' must NOT be checked in script-src or style-src, and fake-attr / img-src-attr
        // must not populate any source rows in #serversources.
        await expect(await getSourceCheckbox(report, "'self'", 'script-src', 'table#serversources').locator()).toBeChecked();
        await expect(
            await getSourceCheckbox(report, 'https://cdn.jsdelivr.net', 'script-src', 'table#serversources').locator()
        ).toBeChecked();
        const serverScriptNone = report.locator('table#serversources tbody tr th[title="\'none\'"]');
        await expect(serverScriptNone).toHaveCount(0);
        await expect(report.locator('table#serversources tbody tr th[title*="evil"]')).toHaveCount(0);

        // Clicking Merge must keep 'self' and 'https:' checked in style-src (not wipe them out with 'none'!)
        await report.locator('button#merge').click();
        await waitForPanelIdle(report);
        await expect(await getSourceCheckbox(report, "'self'", 'style-src').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, 'https:', 'style-src').locator()).toBeChecked();
        await expect(await getSourceCheckbox(report, "'none'", 'style-src').locator()).not.toBeChecked();

        await report.locator('button#abandon').click();
        await waitForPanelIdle(report);
    });

    test('5. uppercase hostnames in Server CSP headers are normalized to lowercase so Accept/Merge does not create duplicate rows', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/reset');

        await testbench.locator('#csp').fill("script-src 'self' https://CDN.JSDelivr.NET/npm/d3/+esm");
        await testbench.locator('form.csp-form button[type="submit"]').click();

        const report = await openPanel('report');
        const details = report.locator('div#serverpolicy details');
        await expect(details).toBeVisible();
        await details.locator('summary').click();

        await expect(
            await getSourceCheckbox(report, 'https://cdn.jsdelivr.net', 'script-src', 'table#serversources').locator()
        ).toBeChecked();
        await expect(report.locator('table#serversources tbody tr th[title="https://CDN.JSDelivr.NET"]')).toHaveCount(0);
    });

    test('6. Policy.sanitizeForAppend() strips invalid source tokens and fake-attr directives', async ({ openPanel }) => {
        const panel = await openPanel('options');
        const sanitized = await panel.evaluate(async () => {
            const { default: Policy } = await import('/include/policy.js');
            return new Policy(
                "script-src 'self' 'bogus-token' https://bad\"host.com https://cdn.jsdelivr.net; img-src 'self' data: ???; fake-attr 'self'; img-src-attr 'self'"
            )
                .sanitizeForAppend()
                .toHeader()
                .trim();
        });
        expect(sanitized).toBe("script-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:;");
    });

    test('7. CSP violations triggered by the previous page during navigation (pagehide/unload) are dropped after reload', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/reset');

        const report = await openPanel('report');
        await testbench.evaluate(() => {
            window.addEventListener('pagehide', () => {
                fetch('https://stale-unload.example.org/beacon').catch(() => {});
            });
            // Start a navigation and immediately supersede it with a second navigation
            // so webNavigation.onBeforeNavigate fires twice before onCommitted.
            location.href = '/?first=1';
            setTimeout(() => {
                location.href = '/?second=1';
            }, 0);
        });

        await expect(testbench).toHaveURL(/\?second=1/);
        await waitForPanelIdle(report);

        await expect(report.locator('table#sources tbody tr th[title="https://*.example.org"]')).toHaveCount(0);
    });

    test('8. stale documentIds survive service worker suspension across a slow navigation', async ({
        context,
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/reset');
        const report = await openPanel('report');

        await testbench.evaluate(() => {
            window.addEventListener('pagehide', () => {
                fetch('https://stale-after-suspend.example.org/beacon').catch(() => {});
            });
        });

        let releaseNav;
        const navHeld = new Promise((resolve) => {
            releaseNav = resolve;
        });
        await context.route('http://127.0.0.1:8123/?slow=1', async (route) => {
            await navHeld;
            await route.continue();
        });

        const navPromise = testbench.goto('http://127.0.0.1:8123/?slow=1');

        await testbench.waitForTimeout(10500);
        const cdp = await context.newCDPSession(testbench);
        await cdp.send('ServiceWorker.enable');
        await cdp.send('ServiceWorker.stopAllWorkers');

        releaseNav();
        await navPromise;
        await waitForPanelIdle(report);

        await expect(report.locator('table#sources tbody tr th[title="https://*.example.org"]')).toHaveCount(0);
    });

    test('18. Back/Forward Cache (bfcache) restoration preserves documentId and reports fresh violations after goBack()', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/frame.html?page=a&hdr=Cache-Control&value=no-cache');

        const getDocId = () =>
            serviceWorker.evaluate(async () => {
                const [tab] = await chrome.tabs.query({ active: true });
                const frame = await chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
                return frame.documentId;
            });

        await testbench.evaluate(() => {
            window.addEventListener('pageshow', (e) => {
                document.body.dataset.restored = String(e.persisted);
            });
            const a = document.createElement('a');
            a.id = 'go-b';
            a.href = '/frame.html?page=b';
            a.textContent = 'Go to page B';
            document.body.appendChild(a);
        });

        const originalDocId = await getDocId();
        const report = await openPanel('report');

        await testbench.evaluate(() => {
            document.body.appendChild(new Image()).src = 'http://before.example.com/pixel.png';
        });
        await expect(await getSourceCheckbox(report, 'http://*.example.com', 'img-src').locator()).toHaveClass(/violation/);

        await testbench.locator('#go-b').click();
        await expect(testbench).toHaveURL(/page=b/);

        await testbench.goBack({ waitUntil: 'commit' });
        await expect(testbench.locator('body')).toHaveAttribute('data-restored', 'true');
        expect(await getDocId()).toBe(originalDocId);

        await testbench.evaluate(() => {
            document.body.appendChild(new Image()).src = 'http://after.example.net/pixel.png';
        });
        await expect(await getSourceCheckbox(report, 'http://*.example.net', 'img-src').locator()).toHaveClass(/violation/);
    });

    test('9. Accept (#accept) saves the server policy while subframes are concurrently committing', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        const source = 'https://assets.example.com';
        await testbench.goto(
            `http://127.0.0.1:8123/?csp=${encodeURIComponent(`img-src 'self' ${source}`)}`
        );

        const report = await openPanel('report');
        await report.locator('#serverpolicy summary').click();
        await expect(report.locator('button#accept')).toBeVisible();

        // Spawn 12 staggered iframes so webNavigation.onCommitted repeatedly queues updateReport()
        await testbench.evaluate(() => {
            for (let i = 0; i < 12; i++) {
                setTimeout(() => {
                    const frame = document.createElement('iframe');
                    frame.src = `/frame.html?i=${i}`;
                    document.body.appendChild(frame);
                }, 15 * i);
            }
        });

        await testbench.locator('iframe').first().waitFor({ state: 'attached' });
        await report.locator('button#accept').click();

        await expect
            .poll(
                async () => {
                    return await serviceWorker.evaluate(async (src) => {
                        const rules = await chrome.declarativeNetRequest.getSessionRules();
                        return rules.some((r) =>
                            (r.action.responseHeaders ?? []).some((h) => h.value?.includes(src))
                        );
                    }, source);
                },
                { timeout: 2000 }
            )
            .toBe(true);
    });

    test('10. Accept (#accept) applies only to the site shown when clicked', async ({
        testbench,
        openPanel,
        serviceWorker,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        const first = `http://127.0.0.1:8123/?csp=${encodeURIComponent("img-src 'self'")}`;
        const second = `http://localhost:8123/?csp=${encodeURIComponent('img-src https://assets.example.net')}`;
        await testbench.goto(first);
        const report = await openPanel('report');
        await report.locator('#serverpolicy summary').click();

        const accept = report.locator('#accept');
        await accept.evaluate((button) => {
            button.addEventListener('click', () => {
                button.dataset.clickedHost = document.querySelector('#frames button.active')?.dataset.value;
            });
        });

        let clicksOnFirstSite = 0;
        for (let attempt = 0; attempt < 20; attempt++) {
            if (attempt) await testbench.goto(first);
            await expect(report.locator('#frames button.active')).toHaveAttribute('data-value', '127.0.0.1');
            await accept.evaluate((button) => delete button.dataset.clickedHost);
            const bounds = await accept.boundingBox();
            expect(bounds).toBeTruthy();

            // Click where Accept was displayed, without waiting for the panel to refresh.
            await testbench.goto(second, { waitUntil: 'commit' });
            await report.mouse.click(bounds.x + bounds.width / 2, bounds.y + bounds.height / 2);
            await waitForPanelIdle(report);

            const clickedHost = await accept.getAttribute('data-clicked-host');
            const secondSiteRules = await serviceWorker.evaluate(async () =>
                (await chrome.declarativeNetRequest.getSessionRules())
                    .filter((rule) => rule.condition.urlFilter === '||localhost^')
                    .map((rule) => rule.id)
            );
            if (clickedHost === '127.0.0.1') {
                clicksOnFirstSite++;
                expect(secondSiteRules, 'Accept saved a rule for the site navigated to').toEqual([]);
            } else if (secondSiteRules.length) {
                await serviceWorker.evaluate(
                    (removeRuleIds) => chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds }),
                    secondSiteRules
                );
            }
        }
        expect(clicksOnFirstSite).toBeGreaterThan(0);
    });

    test('11. submitting a form that returns 204 No Content keeps reporting violations from the page still shown', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/reset');
        await testbench.evaluate(() => {
            // POST /report on the testbench answers 204, so this submit starts a top-frame
            // navigation (webNavigation.onBeforeNavigate) that never commits.
            const form = document.createElement('form');
            form.method = 'post';
            form.action = '/report';
            form.innerHTML = '<button id="no-content-submit" type="submit">Send feedback</button>';
            document.body.prepend(form);
            window.__stillHere = true;
        });

        const report = await openPanel('report');
        await expect.poll(async () => Object.keys(await getReportedViolations(report)).length).toBeGreaterThan(0);

        const responded = testbench.waitForResponse((r) => r.url().endsWith('/report') && r.status() === 204);
        await testbench.locator('#no-content-submit').click();
        await responded;
        await testbench.waitForTimeout(500);
        expect(testbench.url()).toMatch(/127\.0\.0\.1:8123\/$/);
        expect(await testbench.evaluate(() => window.__stillHere), 'the page should still be the same document').toBe(true);

        // The user keeps using the same page; its next violation must still be reported.
        await testbench.locator('#ws-page-btn').click();
        await expect(await getSourceCheckbox(report, 'wss://*.websocket.org', 'connect-src').locator()).toHaveClass(
            /violation/
        );
    });

    test('12. bfcache restoration keeps attributing violations from opaque-origin (sandboxed srcdoc) subframes', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/frame.html?page=a&hdr=Cache-Control&value=no-cache');

        // A sandboxed srcdoc frame has document-uri "about" and initiator "null", so its
        // reports can only be attributed via tab.documents.
        await testbench.evaluate(async () => {
            window.addEventListener('pageshow', (e) => {
                document.body.dataset.restored = String(e.persisted);
            });
            const a = document.createElement('a');
            a.id = 'go-b';
            a.href = '/frame.html?page=b';
            a.textContent = 'Go to page B';
            document.body.appendChild(a);
            await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                ifr.sandbox = 'allow-scripts';
                ifr.srcdoc =
                    '<!doctype html><script>addEventListener("message", (e) => { new Image().src = e.data; });</script>';
                ifr.onload = resolve;
                document.body.appendChild(ifr);
            });
        });

        const loadImageInSandboxedFrame = (url) =>
            testbench.evaluate((src) => document.querySelector('iframe[sandbox]').contentWindow.postMessage(src, '*'), url);

        const report = await openPanel('report');

        await loadImageInSandboxedFrame('http://before.example.com/pixel.png');
        await expect(await getSourceCheckbox(report, 'http://*.example.com', 'img-src').locator()).toHaveClass(/violation/);

        await testbench.locator('#go-b').click();
        await expect(testbench).toHaveURL(/page=b/);
        await testbench.goBack({ waitUntil: 'commit' });
        await expect(testbench.locator('body')).toHaveAttribute('data-restored', 'true');

        await loadImageInSandboxedFrame('http://after.example.net/pixel.png');
        await expect(await getSourceCheckbox(report, 'http://*.example.net', 'img-src').locator()).toHaveClass(/violation/);
    });

    test('13. Report panel honours checkbox and #serversources edits while the page loads subframes', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 0);
        const keep = 'https://keep.example.com';
        const drop = 'https://drop.example.org';
        await testbench.goto(`http://127.0.0.1:8123/?csp=${encodeURIComponent(`img-src 'self' ${keep} ${drop}`)}`);

        // Open Server Suggested Policy and untick one source so #serversources is marked dirty.
        const report = await openPanel('report');
        await report.locator('#serverpolicy summary').click();
        await getSourceCheckbox(report, drop, 'img-src', 'table#serversources').uncheck();
        await expect(report.locator('table#serversources')).toHaveAttribute('data-dirty', 'true');

        // Spawn 10 subframes while clicking a checkbox in #sources directly (without retry helper).
        const selfScript = await getSourceCheckbox(report, "'self'", 'script-src').locator();
        await testbench.locator('#many-frames-btn').click();
        await selfScript.click();
        await expect(testbench.locator('#badge-special')).toHaveText('10 Frames Created');
        await expect(report.locator('#frames button[data-value="fake10.localhost"]')).toBeVisible();
        await waitForPanelIdle(report);
        await expect(selfScript).toBeChecked();

        // Merging the server policy must preserve both the #sources edit and the unticked #serversources row.
        await report.locator('button#merge').click();
        await waitForPanelIdle(report);

        await expect(selfScript).toBeChecked();
        await expect(await getSourceCheckbox(report, keep, 'img-src').locator()).toBeChecked();
        await expect(report.locator(`table#sources tbody tr th[title="${drop}"]`)).toHaveCount(0);
    });

    test('14. pressing Stop on a committed-but-still-loading page keeps its sandboxed subframe attributed', async ({
        context,
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/frame.html?page=a');
        const report = await openPanel('report');

        let release;
        const held = new Promise((r) => (release = r));
        await context.route('https://hang.example.com/**', async (route) => {
            await held;
            await route.fulfill({ status: 200, body: '' });
        });
        try {
            await testbench.goto('http://127.0.0.1:8123/frame.html?page=b', { waitUntil: 'commit' });
            await testbench.evaluate(async () => {
                document.body.appendChild(new Image()).src = 'https://hang.example.com/slow.png';
                await new Promise((resolve) => {
                    const ifr = document.createElement('iframe');
                    ifr.sandbox = 'allow-scripts';
                    ifr.srcdoc =
                        '<!doctype html><script>addEventListener("message", (e) => { new Image().src = e.data; });</script>';
                    ifr.onload = resolve;
                    document.body.appendChild(ifr);
                });
            });
            expect(await testbench.evaluate(() => document.readyState)).not.toBe('complete');

            const cdp = await context.newCDPSession(testbench);
            await cdp.send('Page.stopLoading');
            await testbench.waitForTimeout(500);
            expect(testbench.url()).toContain('page=b');

            await testbench.evaluate(() =>
                document.querySelector('iframe[sandbox]').contentWindow.postMessage('http://after-stop.example.net/x.png', '*')
            );
            await expect(await getSourceCheckbox(report, 'http://*.example.net', 'img-src').locator()).toHaveClass(/violation/);
        } finally {
            release();
            await context.unroute('https://hang.example.com/**');
        }
    });

    test('15. a checkbox edit after the selected frame origin disappears is saved for the host whose table is shown', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.reload();
        const report = await openPanel('report');
        await getSourceCheckbox(report, "'self'", 'frame-src').check();
        await getSourceCheckbox(report, 'https://example.com', 'frame-src').check();
        await testbench.reload();

        await report.locator('#frames button[data-value="example.com"]').click();
        await waitForPanelIdle(report);
        await expect(report.locator('#frames button[data-value="example.com"]')).toHaveClass(/active/);

        await testbench.evaluate(() => {
            document.querySelector('iframe[src="https://example.com"]').src = 'about:blank';
        });
        await expect(report.locator('#frames button[data-value="example.com"]')).toHaveCount(0);
        await waitForPanelIdle(report);

        await expect(report.locator('#frames button[data-value="127.0.0.1"]')).toHaveClass(/active/);
        await (await getSourceCheckbox(report, "'self'", 'img-src').locator()).click();
        await waitForPanelIdle(report);

        await expect
            .poll(() =>
                serviceWorker.evaluate(async () =>
                    (await chrome.declarativeNetRequest.getSessionRules())
                        .filter((r) => r.condition.urlFilter === '||127.0.0.1^')
                        .flatMap((r) => r.action.responseHeaders ?? [])
                        .map((h) => h.value)
                        .join('\n')
                )
            )
            .toMatch(/frame-src[^;]*https:\/\/example\.com/);
    });

    test('16. a subframe committing during an aborted top-level 204 navigation does not lose the page documents', async ({
        context,
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/frame.html?page=a');

        await testbench.evaluate(async () => {
            const form = document.createElement('form');
            form.method = 'post';
            form.action = '/slow-204';
            form.innerHTML = '<button id="send" type="submit">Send</button>';
            document.body.prepend(form);

            await new Promise((resolve) => {
                const sandboxed = document.createElement('iframe');
                sandboxed.sandbox = 'allow-scripts';
                sandboxed.srcdoc =
                    '<!doctype html><script>addEventListener("message", (e) => { new Image().src = e.data; });</script>';
                sandboxed.onload = resolve;
                document.body.appendChild(sandboxed);
            });
        });

        const report = await openPanel('report');
        const kAd = 'http://127.0.0.1:8123/frame.html?ad=2';
        const kSubmit = 'http://127.0.0.1:8123/slow-204';
        let markSubmitStarted;
        const submitStarted = new Promise((r) => (markSubmitStarted = r));
        let markAdFulfilled;
        const adFulfilled = new Promise((r) => (markAdFulfilled = r));

        await context.route(kAd, async (route) => {
            await submitStarted;
            await route.continue();
            markAdFulfilled();
        });
        await context.route(kSubmit, async (route) => {
            markSubmitStarted();
            await adFulfilled;
            await new Promise((r) => setTimeout(r, 150));
            await route.fulfill({ status: 204 });
        });

        try {
            await testbench.evaluate((src) => {
                const ad = document.createElement('iframe');
                ad.src = src;
                document.body.appendChild(ad);
            }, kAd);

            const responded = testbench.waitForResponse((r) => r.url() === kSubmit);
            await testbench.locator('#send').click();
            await responded;
            await testbench.waitForTimeout(200);

            await testbench.evaluate(() =>
                document.querySelector('iframe[sandbox]').contentWindow.postMessage('http://after.example.net/pixel.png', '*')
            );
            await expect(await getSourceCheckbox(report, 'http://*.example.net', 'img-src').locator()).toHaveClass(/violation/);
        } finally {
            await context.unroute(kSubmit);
            await context.unroute(kAd);
        }
    });

    test('17. pressing Stop on a committed cross-origin page or hitting a network error page does not leave the previous origin attributed to the tab', async ({
        context,
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.reload();
        const report = await openPanel('report');
        await getSourceCheckbox(report, "'self'", 'worker-src').check();
        await testbench.reload();
        await testbench.locator('#sw-reg-btn').click();
        await expect(testbench.locator('#badge-sw')).toHaveText(/^(Registered|Controlling Page)$/);
        await testbench.reload();
        await expect(testbench.locator('#badge-sw')).toHaveText('Controlling Page');
        await report.close();

        const kHang = 'https://hang.example.com/**';
        const kUnresolvable = 'https://unresolvable.example.org/';
        let release;
        const held = new Promise((r) => (release = r));
        await context.route(kHang, async (route) => {
            await held;
            await route.fulfill({ status: 200, body: '' });
        });
        await context.route(kUnresolvable, (route) => route.abort('namenotresolved'));

        const getBadges = () =>
            serviceWorker.evaluate(async () => {
                const tabs = await chrome.tabs.query({});
                return Object.fromEntries(
                    await Promise.all(
                        tabs.map(async (t) => [new URL(t.url).hostname, await chrome.action.getBadgeText({ tabId: t.id })])
                    )
                );
            });

        let secondTab;
        try {
            // 1. Navigate Tab 1 cross-origin to localhost, hang on an image, and press Stop.
            await testbench.goto('http://localhost:8123/frame.html?page=b', { waitUntil: 'commit' });
            await testbench.evaluate(() => {
                document.body.appendChild(new Image()).src = 'https://hang.example.com/slow.png';
            });
            const cdp = await context.newCDPSession(testbench);
            await cdp.send('Page.stopLoading');
            await testbench.waitForTimeout(300);

            // Trigger a 127.0.0.1 Service Worker violation in Tab 2; it must not badge Tab 1 (now on localhost).
            secondTab = await context.newPage();
            await secondTab.goto('http://127.0.0.1:8123/');
            await expect(secondTab.locator('#badge-sw')).toHaveText('Controlling Page');
            await secondTab.locator('#ws-sw-btn').click();
            await expect(secondTab.locator('#badge-ws')).toContainText('Blocked');

            const badgesAfterStop = await getBadges();
            expect(badgesAfterStop['127.0.0.1']).toBe('!');
            expect(badgesAfterStop['localhost']).toBe('');

            // 2. Return Tab 1 to 127.0.0.1, then navigate to a DNS-error page (which commits an error page
            //    and fires onErrorOccurred without onCommitted); a new SW violation must not badge the error tab.
            await testbench.goto('http://127.0.0.1:8123/frame.html?page=a');
            await testbench.evaluate((href) => {
                location.href = href;
            }, kUnresolvable);
            await expect
                .poll(async () => (await getBadges())['unresolvable.example.org'])
                .toBeDefined();
            await secondTab.evaluate(async () => {
                for (const reg of await navigator.serviceWorker.getRegistrations()) await reg.unregister();
            });
            await secondTab.reload();
            await secondTab.locator('#sw-reg-btn').click();
            await expect(secondTab.locator('#badge-sw')).toHaveText(/^(Registered|Controlling Page)$/);
            await secondTab.reload();
            await secondTab.locator('#ws-sw-btn').click();
            await expect(secondTab.locator('#badge-ws')).toContainText('Blocked');

            const badgesAfterErrorPage = await getBadges();
            expect(badgesAfterErrorPage['127.0.0.1']).toBe('!');
            expect(badgesAfterErrorPage['unresolvable.example.org']).toBe('');
        } finally {
            release();
            await context.unroute(kHang);
            await context.unroute(kUnresolvable);
            if (secondTab) {
                await secondTab.evaluate(async () => {
                    for (const reg of await navigator.serviceWorker.getRegistrations()) await reg.unregister();
                });
                await secondTab.close();
            }
            await testbench.bringToFront();
        }
    });

    test('19. bfcache restoration after a network error page keeps reporting violations from the page and its subframes', async ({
        context,
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/frame.html?page=a&hdr=Cache-Control&value=no-cache');

        await testbench.evaluate(async () => {
            window.addEventListener('pageshow', (e) => {
                document.body.dataset.restored = String(e.persisted);
            });
            await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                ifr.sandbox = 'allow-scripts';
                ifr.srcdoc =
                    '<!doctype html><script>addEventListener("message", (e) => { new Image().src = e.data; });</script>';
                ifr.onload = resolve;
                document.body.appendChild(ifr);
            });
        });

        const kUnresolvable = 'https://unresolvable.example.org/';
        await context.route(kUnresolvable, (route) => route.abort('namenotresolved'));

        const report = await openPanel('report');
        try {
            await testbench.evaluate((href) => {
                location.href = href;
            }, kUnresolvable);
            await expect
                .poll(() =>
                    serviceWorker.evaluate(async () => {
                        const [tab] = await chrome.tabs.query({ active: true });
                        return tab?.url;
                    })
                )
                .toBe(kUnresolvable);

            await testbench.goBack({ waitUntil: 'commit' });
            await expect(testbench.locator('body')).toHaveAttribute('data-restored', 'true');

            // Both top-level and bfcache-restored subframe violations must still be reported.
            await testbench.evaluate(() => {
                document.body.appendChild(new Image()).src = 'http://top-after-error.example.com/pixel.png';
                document
                    .querySelector('iframe[sandbox]')
                    .contentWindow.postMessage('http://sub-after-error.example.net/pixel.png', '*');
            });
            await expect(await getSourceCheckbox(report, 'http://*.example.com', 'img-src').locator()).toHaveClass(
                /violation/
            );
            await expect(await getSourceCheckbox(report, 'http://*.example.net', 'img-src').locator()).toHaveClass(
                /violation/
            );
        } finally {
            await context.unroute(kUnresolvable);
        }
    });

    test('20. a subframe committing on the previous tab during a tab switch does not overwrite the active tab report', async ({
        context,
        testbench,
        openPanel,
    }) => {
        await testbench.goto('http://127.0.0.1:8123/frame.html?page=1');
        const secondTab = await context.newPage();
        try {
            await secondTab.goto('http://localhost:8123/frame.html?page=2');
            await testbench.bringToFront();

            const report = await openPanel('report');
            await expect(report.locator('#frames button.active')).toHaveAttribute('data-value', '127.0.0.1');

            // Pause onCommitted's initial getActiveTab() after it resolves to Tab 1,
            // so the tab switch to Tab 2 commits to the panel before onCommitted acquires
            // the "report" lock.
            await report.evaluate(() => {
                const orig = chrome.tabs.query.bind(chrome.tabs);
                window.__queryPaused = new Promise((resolve) => {
                    window.__markQueryPaused = resolve;
                });
                const gate = new Promise((resolve) => {
                    window.__releaseQuery = resolve;
                });
                chrome.tabs.query = async (...args) => {
                    chrome.tabs.query = orig;
                    const result = await orig(...args);
                    window.__markQueryPaused();
                    await gate;
                    return result;
                };
            });

            await testbench.evaluate(() => {
                const ifr = document.createElement('iframe');
                ifr.src = '/frame.html?sub=1';
                document.body.appendChild(ifr);
            });
            await report.evaluate(() => window.__queryPaused);

            await secondTab.bringToFront();
            await expect(report.locator('#frames button.active')).toHaveAttribute('data-value', 'localhost');

            await report.evaluate(() => window.__releaseQuery());
            await waitForPanelIdle(report);

            await expect(report.locator('#frames button.active')).toHaveAttribute('data-value', 'localhost');
        } finally {
            await secondTab.close();
            await testbench.bringToFront();
        }
    });

    test('21. clicking a file download (Content-Disposition: attachment) keeps reporting violations from the page and its opaque subframes', async ({
        context,
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/frame.html?page=a');

        const kDownload = 'http://127.0.0.1:8123/download.txt';
        await context.route(kDownload, (route) =>
            route.fulfill({
                status: 200,
                headers: {
                    'Content-Type': 'text/plain',
                    'Content-Disposition': 'attachment; filename="test.txt"',
                },
                body: 'hello',
            })
        );

        await testbench.evaluate(async (href) => {
            window.__stillHere = true;
            const a = document.createElement('a');
            a.id = 'dl-link';
            a.href = href;
            a.textContent = 'Download';
            document.body.prepend(a);
            await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                ifr.sandbox = 'allow-scripts';
                ifr.srcdoc =
                    '<!doctype html><script>addEventListener("message", (e) => { new Image().src = e.data; });</script>';
                ifr.onload = resolve;
                document.body.appendChild(ifr);
            });
        }, kDownload);

        const report = await openPanel('report');
        try {
            const [download] = await Promise.all([
                testbench.waitForEvent('download'),
                testbench.locator('#dl-link').click(),
            ]);
            await download.cancel().catch(() => {});
            await testbench.waitForTimeout(200);
            expect(await testbench.evaluate(() => window.__stillHere)).toBe(true);

            await testbench.evaluate(() => {
                document.body.appendChild(new Image()).src = 'http://top-after-dl.example.com/pixel.png';
                document
                    .querySelector('iframe[sandbox]')
                    .contentWindow.postMessage('http://sub-after-dl.example.net/pixel.png', '*');
            });
            await expect(await getSourceCheckbox(report, 'http://*.example.com', 'img-src').locator()).toHaveClass(
                /violation/
            );
            await expect(await getSourceCheckbox(report, 'http://*.example.net', 'img-src').locator()).toHaveClass(
                /violation/
            );
        } finally {
            await context.unroute(kDownload);
        }
    });

    test('22. late pagehide CSP violation from a subframe on the previous page is dropped after top-level navigation', async ({
        serviceWorker,
        testbench,
        openPanel,
    }) => {
        await setDefaultPolicy(serviceWorker, 1);
        await testbench.goto('http://127.0.0.1:8123/frame.html?page=a');

        await testbench.evaluate(async () => {
            await new Promise((resolve) => {
                const ifr = document.createElement('iframe');
                ifr.src = '/frame.html?sub=1';
                ifr.onload = () => {
                    ifr.contentWindow.addEventListener('pagehide', () => {
                        ifr.contentWindow.fetch('https://stale-sub-unload.example.org/beacon').catch(() => {});
                    });
                    resolve();
                };
                document.body.appendChild(ifr);
            });
        });

        const report = await openPanel('report');
        await testbench.goto('http://127.0.0.1:8123/frame.html?page=b');
        await waitForPanelIdle(report);

        await expect(report.locator('table#sources tbody tr th[title="https://*.example.org"]')).toHaveCount(0);
    });
});
