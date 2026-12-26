// Recheck the authorized server-rendered scope, without replacing an operator's working view.
(() => {
    const canvas = document.querySelector('.topology');
    const bar = canvas.querySelector('.tp-refresh');
    const main = canvas.closest('main');
    const panel = canvas.querySelector('.tp-panel');
    const notice = panel?.querySelector('[data-panel-notice]');
    const buttons = canvas.querySelectorAll('[data-refresh]');
    const access = new Set(bar.dataset.access.split('|'));
    const autoPoll = bar.dataset.autoPoll !== 'false';
    let pending = false;
    let changed = false;
    let timer;

    function snapshot(source) {
        const copy = source.cloneNode(true);
        // CSRF tokens are re-masked on every response, so they are never content changes.
        copy.querySelectorAll('script, dialog, .tp-refresh, .tp-preview, [data-result], [data-collapse-domains], input[name="csrfmiddlewaretoken"]').forEach(node => node.remove());
        copy.querySelectorAll('[data-device-revision]').forEach(grid => grid.replaceChildren());
        copy.querySelectorAll('details').forEach(node => node.removeAttribute('open'));
        copy.querySelectorAll('[data-revealed]').forEach(node => node.removeAttribute('data-revealed'));
        copy.querySelectorAll('.tp-domain-heading button').forEach(node => node.remove());
        copy.querySelectorAll('a[href]').forEach(link => {
            const url = new URL(link.getAttribute('href'), location.href);
            url.searchParams.delete('focus');
            url.searchParams.delete('child');
            link.setAttribute('href', url.pathname + url.search);
        });
        copy.normalize();
        const text = document.createTreeWalker(copy, NodeFilter.SHOW_TEXT);
        while (text.nextNode()) text.currentNode.data = text.currentNode.data.trim();
        return copy;
    }

    const initial = snapshot(canvas);

    function announce(failed) {
        const text = failed ? bar.dataset.failure : changed ? bar.dataset.update : '';
        const showInPanel = Boolean(notice && panel?.open);
        bar.querySelector('strong').textContent = showInPanel ? '' : text;
        bar.classList.toggle('tp-warning', failed);
        bar.querySelector('button span').textContent = failed ? bar.dataset.retry : bar.dataset.label;
        if (notice) {
            notice.hidden = !text || !showInPanel;
            notice.querySelector('span').textContent = showInPanel ? text : '';
            notice.querySelector('button').textContent = failed ? bar.dataset.retry : bar.dataset.label;
        }
    }

    function removeRestrictedView() {
        document.dispatchEvent(new Event('topology-denied'));
        document.querySelector('.tp-shell').replaceChildren();
        history.replaceState(null, '', location.pathname + location.search);
        location.reload();
    }

    async function readScope(url) {
        const response = await fetch(url, {
            headers: {'X-Topology-Read': '1', 'X-Topology-Check': '1'},
            cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(20000)
        });
        if (response.type === 'opaqueredirect' || [401, 403, 404].includes(response.status)) {
            removeRestrictedView();
            return null;
        }
        if (!response.ok) throw new Error();
        const page = new DOMParser().parseFromString(await response.text(), 'text/html');
        const fresh = page.querySelector('.topology');
        const rights = fresh?.querySelector('.tp-refresh')?.dataset.access;
        if (!rights) throw new Error();
        const allowed = new Set(rights.split('|'));
        if ([...access].some(key => !allowed.has(key))) {
            removeRestrictedView();
            return null;
        }
        if (allowed.size !== access.size) changed = true;
        return fresh;
    }

    async function check(manual = false) {
        if (pending || document.hidden) return;
        if (!manual && !autoPoll) return;
        if (manual && !panel?.open) {
            remember();
            location.reload();
            return;
        }
        pending = true;
        buttons.forEach(button => { button.disabled = true; });
        try {
            const fresh = await readScope(location.pathname + location.search);
            if (!fresh) return;
            if (manual) {
                if (panel?.open) panel.dispatchEvent(new Event('topology-refresh'));
                else {
                    remember();
                    location.reload();
                }
                return;
            }
            changed ||= !initial.isEqualNode(snapshot(fresh));
            for (const preview of canvas.querySelectorAll('.tp-preview[data-source]:not([hidden])')) {
                const list = preview.querySelector('.tp-device-list');
                if (!list || document.hidden) continue;
                const page = await readScope(preview.dataset.source);
                if (!page) return;
                if (list.isConnected && !preview.hidden) {
                    changed ||= !snapshot(list).isEqualNode(snapshot(page.querySelector('.tp-device-list')));
                }
            }
            announce(false);
        } catch {
            announce(true);
        } finally {
            pending = false;
            buttons.forEach(button => { button.disabled = false; });
        }
    }

    function schedule() {
        clearInterval(timer);
        if (!document.hidden && autoPoll) timer = setInterval(check, 60000);
    }
    buttons.forEach(button => button.addEventListener('click', () => check(true)));
    document.addEventListener('visibilitychange', () => {
        schedule();
        if (!document.hidden && autoPoll) check();
    });
    schedule();

    // Keep only navigation information in this history entry. Never serialize panel input.
    function disclosureKey(item) {
        const record = item.closest('article[id]') || canvas;
        return [record.id, [...record.querySelectorAll('details')].indexOf(item)].join('/');
    }

    // A chain may repeat a certificate, and a table can have both a button and a menu entry.
    function linksTo(href) {
        return [...document.links].filter(link => link.href === href);
    }

    function remember(link) {
        const open = [...canvas.querySelectorAll('details[open]')].map(disclosureKey);
        const occurrence = link ? linksTo(link.href).indexOf(link) : 0;
        history.replaceState({...history.state, scroll: main.scrollTop, open, returningTo: link?.href, occurrence}, '');
    }

    function replaceScope(url) {
        remember();
        history.replaceState({...history.state, gear: null}, '', url);
        location.reload();
    }

    canvas.addEventListener('submit', event => {
        const form = event.target;
        if (!form.matches('.tp-search') || form.closest('.tp-preview')) return;
        event.preventDefault();
        const url = new URL(form.action);
        url.search = new URLSearchParams(new FormData(form));
        replaceScope(url);
    });

    document.addEventListener('click', event => {
        const link = event.target.closest('a[href]');
        if (!link || link.closest('dialog') || link.dataset.panel || event.defaultPrevented ||
            event.ctrlKey || event.shiftKey || event.altKey || event.metaKey) return;
        if (link.matches('[data-disclosure], [data-device-view], .tp-search a, [data-result] a[href*="show=all"]') && !link.closest('.tp-preview')) {
            event.preventDefault();
            replaceScope(link.href);
        } else remember(link);
    });

    function restore() {
        const state = history.state;
        if (panel?.open) return;
        const result = canvas.querySelector('[data-revealed]');
        if (result && /[?&](focus|child)=/.test(location.search)) {
            result.focus();
            result.scrollIntoView({block:'center'});
            const url = new URL(location.href);
            url.searchParams.delete('focus');
            url.searchParams.delete('child');
            history.replaceState({...state, returningTo: null}, '', url);
            return;
        }
        if (state?.open) {
            canvas.querySelectorAll('details').forEach(item => {
                item.open = state.open.includes(disclosureKey(item));
            });
        }
        if (state?.scroll != null) main.scrollTop = state.scroll;
        if (state?.returningTo) {
            const matches = linksTo(state.returningTo);
            const link = matches[state.occurrence] || matches[0];
            const menu = link?.closest('.dropdown-menu');
            const control = menu?.parentElement.querySelector('[data-bs-toggle]') || link;
            control?.focus({preventScroll: true});
        } else if (location.hash.startsWith('#issuance-')) {
            canvas.querySelector('article:target a')?.focus();
        } else if (!state?.gear && !location.hash) {
            const heading = canvas.querySelector('h1');
            if (heading) {
                heading.tabIndex = -1;
                heading.focus({preventScroll:true});
            }
        }
    }
    window.addEventListener('pageshow', event => {
        restore();
        if (event.persisted) check();
    });
    document.addEventListener('previews-restored', restore);
})();
