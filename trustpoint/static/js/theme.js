// Based on theme.js from Django admin (BSD 3-clause).
// Loaded synchronously in <head> so the resolved theme is applied before first paint.
{
    const root = document.documentElement;
    const media = window.matchMedia('(prefers-color-scheme: dark)');

    function resolveTheme(mode) {
        if (mode === 'light' || mode === 'dark') {
            return mode;
        }
        return media.matches ? 'dark' : 'light';
    }

    function applyTheme(mode, persist) {
        const resolved = resolveTheme(mode);
        root.dataset.theme = resolved;
        root.dataset.bsTheme = resolved;
        root.dataset.themeMode = mode === 'light' || mode === 'dark' ? mode : 'system';
        if (persist) {
            if (mode === 'light' || mode === 'dark') {
                localStorage.setItem('theme', mode);
            } else {
                localStorage.removeItem('theme');
            }
        }
    }

    function preferredMode() {
        const serverTheme = root.dataset.userTheme;
        if (serverTheme === 'light' || serverTheme === 'dark') {
            return serverTheme;
        }
        const stored = localStorage.getItem('theme');
        return stored === 'light' || stored === 'dark' ? stored : 'system';
    }

    function setTheme(mode, persist = true) {
        applyTheme(mode, persist);
    }

    function cycleTheme() {
        const current = root.dataset.theme || resolveTheme(preferredMode());
        setTheme(current === 'light' ? 'dark' : 'light');
    }

    function setupTheme() {
        document.querySelectorAll('.theme-toggle').forEach((button) => {
            button.addEventListener('click', cycleTheme);
        });
        document.querySelectorAll('[data-theme-selector]').forEach((selector) => {
            selector.addEventListener('change', (event) => {
                setTheme(event.target.value);
            });
        });
    }

    // Apply immediately; this runs before the stylesheets and body are painted.
    applyTheme(preferredMode(), false);

    media.addEventListener('change', () => {
        if (preferredMode() === 'system') {
            applyTheme('system', false);
        }
    });

    if (document.readyState === 'loading') {
        window.addEventListener('DOMContentLoaded', setupTheme, { once: true });
    } else {
        setupTheme();
    }

    window.tpSetTheme = setTheme;
}
