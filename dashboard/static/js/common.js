/**
 * OpenGuard Kids (OGK) — Shared Dashboard Utilities (Auth, CSRF, Formatting, Nav, NT2/Category Helpers).
 * Security: Never inject untrusted strings into innerHTML; always use textContent.
 */
(function initOgkCommon(global) {
    'use strict';

    const TOKEN_KEY = 'ogk_access_token';
    const CHILD_STORAGE_KEY = 'ogk_selected_child_id';

    const CATEGORY_ORDER = [
        'education',
        'kids_entertainment',
        'social_media',
        'online_games',
        'harmful_content',
        'uncategorized'
    ];

    const CATEGORY_META = {
        education: {
            key: 'education',
            label: 'Giáo dục & Học tập',
            short: 'Giáo dục',
            color: '#14B8A6',
            soft: '#CCFBF1',
            ink: '#0F766E'
        },
        kids_entertainment: {
            key: 'kids_entertainment',
            label: 'Giải trí phù hợp lứa tuổi',
            short: 'Giải trí',
            color: '#F59E0B',
            soft: '#FEF3C7',
            ink: '#92400E'
        },
        social_media: {
            key: 'social_media',
            label: 'Mạng xã hội',
            short: 'Mạng XH',
            color: '#EC4899',
            soft: '#FCE7F3',
            ink: '#9D174D'
        },
        online_games: {
            key: 'online_games',
            label: 'Trò chơi trực tuyến',
            short: 'Trò chơi',
            color: '#8B5CF6',
            soft: '#F3E8FF',
            ink: '#5B21B6'
        },
        harmful_content: {
            key: 'harmful_content',
            label: 'Không phù hợp lứa tuổi',
            short: 'Không phù hợp',
            color: '#EF4444',
            soft: '#FEE2E2',
            ink: '#991B1B'
        },
        uncategorized: {
            key: 'uncategorized',
            label: 'Chưa phân loại',
            short: 'Chưa phân loại',
            color: '#94A3B8',
            soft: '#F1F5F9',
            ink: '#334155'
        }
    };

    const MULTIPART_PUBLIC_SUFFIXES = new Set([
        'edu.vn', 'gov.vn', 'com.vn', 'net.vn', 'org.vn', 'info.vn', 'ac.vn',
        'co.uk', 'org.uk', 'ac.uk', 'com.au', 'edu.au', 'co.jp', 'ne.jp'
    ]);

    function toSecondLevelDomain(rawSubject) {
        let host = String(rawSubject || '').trim().toLowerCase();
        if (!host) {
            return '';
        }
        if (host.startsWith('*.')) {
            host = host.slice(2);
        }
        host = host.replace(/\.+$/, '');
        const parts = host.split('.').filter(Boolean);
        if (parts.length <= 2) {
            return host;
        }
        const tail2 = parts.slice(-2).join('.');
        if (MULTIPART_PUBLIC_SUFFIXES.has(tail2) && parts.length >= 3) {
            return parts.slice(-3).join('.');
        }
        return tail2;
    }

    function classifySubject(subject, domainCategoryMap, isBlockedHint) {
        const cleaned = String(subject || '').trim().toLowerCase();
        if (!cleaned) {
            return 'uncategorized';
        }
        if (domainCategoryMap && typeof domainCategoryMap.get === 'function') {
            const direct = domainCategoryMap.get(cleaned);
            if (direct) {
                return direct === 'emergency_nt6' ? 'education' : (CATEGORY_META[direct] ? direct : 'uncategorized');
            }
            const sld = toSecondLevelDomain(cleaned);
            const sldCat = domainCategoryMap.get(sld);
            if (sldCat) {
                return sldCat === 'emergency_nt6' ? 'education' : (CATEGORY_META[sldCat] ? sldCat : 'uncategorized');
            }
        }
        if (isBlockedHint) {
            return 'harmful_content';
        }
        if (/(scratch|code|pycharm|vscode|winword|excel|powerpnt|onenote|anki|geogebra|zoom|teams|khan|duolingo|vio\.edu|olm\.vn|hocmai|wikipedia|111\.vn|unicef|edu)/.test(cleaned)) {
            return 'education';
        }
        if (/(tiktok|facebook|instagram|threads|discord|zalo|messenger|telegram|snapchat|x\.com|twitter)/.test(cleaned)) {
            return 'social_media';
        }
        if (/(roblox|minecraft|steam|epicgames|valorant|genshin|league|riot|poki|crazygames)/.test(cleaned)) {
            return 'online_games';
        }
        if (/(youtube|netflix|spotify|vlc|disney|cartoon|pops|bilibili)/.test(cleaned)) {
            return 'kids_entertainment';
        }
        if (/(tor|protonvpn|nordvpn|psiphon|ultrasurf|18\+|porn|gamble|bet)/.test(cleaned)) {
            return 'harmful_content';
        }
        return 'uncategorized';
    }

    function getSavedChildId() {
        const param = new URLSearchParams(global.location.search).get('child_id');
        if (param && Number(param) > 0) {
            return Number(param);
        }
        const stored = global.localStorage.getItem(CHILD_STORAGE_KEY);
        return stored && Number(stored) > 0 ? Number(stored) : null;
    }

    function persistSelectedChildId(childId) {
        const url = new URL(global.location.href);
        if (!childId) {
            url.searchParams.delete('child_id');
            global.history.replaceState({}, '', url.pathname + url.search);
            return;
        }
        global.localStorage.setItem(CHILD_STORAGE_KEY, String(childId));
        url.searchParams.set('child_id', String(childId));
        global.history.replaceState({}, '', url.pathname + url.search);
    }

    function showToast(message, variant) {
        const container = document.getElementById('toast-container');
        if (!container) {
            return;
        }
        const el = document.createElement('div');
        el.className = 'toast toast-' + (variant || 'info');
        el.textContent = String(message || '');
        container.appendChild(el);
        global.setTimeout(() => {
            el.remove();
        }, 4500);
    }

    function getCsrfToken() {
        const match = document.cookie.match(/(?:^|;\s*)ogk_csrf_token=([^;]+)/);
        return match ? decodeURIComponent(match[1]) : '';
    }

    let pendingRefresh = null;

    // HTTP requests and WebSocket reconnects share one refresh per page.
    function refreshSession() {
        if (!pendingRefresh) {
            pendingRefresh = requestRefresh().finally(() => { pendingRefresh = null; });
        }
        return pendingRefresh;
    }

    async function refreshSessionToken() {
        return (await refreshSession()) === 'refreshed';
    }

    async function requestRefresh() {
        try {
            const headers = {};
            const csrf = getCsrfToken();
            if (csrf) {
                headers['X-CSRF-Token'] = csrf;
            }
            const res = await fetch('/api/v1/auth/refresh', {
                method: 'POST',
                credentials: 'include',
                headers
            });
            if (!res.ok) {
                return res.status === 401 || res.status === 403 ? 'expired' : 'error';
            }
            const data = await res.json();
            if (data && data.access_token) {
                global.sessionStorage.setItem(TOKEN_KEY, data.access_token);
            }
            return 'refreshed';
        } catch (_err) {
            return 'error';
        }
    }

    async function apiFetch(url, options, { redirectOnUnauthorized = true, retried = false } = {}) {
        const opts = Object.assign({ credentials: 'include' }, options || {});
        const headers = Object.assign({}, opts.headers || {});
        const method = String(opts.method || 'GET').toUpperCase();
        const token = global.sessionStorage.getItem(TOKEN_KEY);
        if (token && !headers.Authorization) {
            headers.Authorization = 'Bearer ' + token;
        }
        if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && !headers['X-CSRF-Token']) {
            const csrf = getCsrfToken();
            if (csrf) {
                headers['X-CSRF-Token'] = csrf;
            }
        }
        opts.headers = headers;

        const res = await fetch(url, opts);
        if (res.status === 401 && !retried) {
            // A late 401 may belong to the token replaced by another request.
            const current = global.sessionStorage.getItem(TOKEN_KEY);
            const refreshed = (current && current !== token) || await refreshSessionToken();
            if (refreshed) {
                return apiFetch(url, options, { redirectOnUnauthorized, retried: true });
            }
        }
        if (res.status === 401 && redirectOnUnauthorized) {
            global.sessionStorage.removeItem(TOKEN_KEY);
            global.location.replace('/dashboard/login');
        }
        return res;
    }

    async function extractErrorMessage(res, fallback) {
        try {
            const body = await res.json();
            if (body && body.detail) {
                if (typeof body.detail === 'string') {
                    return body.detail;
                }
                if (body.detail.message) {
                    return body.detail.message;
                }
                if (Array.isArray(body.detail) && body.detail[0] && body.detail[0].msg) {
                    return body.detail[0].msg;
                }
            }
        } catch (_err) {
            // ignore JSON parse failure
        }
        return fallback + ' (HTTP ' + res.status + ')';
    }

    function parseUtcDate(isoString) {
        const raw = String(isoString || '');
        return new Date(/(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw) ? raw : raw + 'Z');
    }

    const policyOffset = Number(global.document?.documentElement?.dataset?.policyOffset ?? 420);

    // Use UTC getters on this shifted value only for policy calendar fields.
    function policyClock(date = new Date()) {
        return new Date(date.getTime() + policyOffset * 60000);
    }

    function policyDay(date = new Date()) {
        return Number.isNaN(date.getTime()) ? '' : policyClock(date).toISOString().slice(0, 10);
    }

    async function fetchPages(base, listKey, totalKey, isCurrent) {
        const rows = [];
        let summary;
        do {
            const response = await apiFetch(base + '&offset=' + rows.length);
            if (!isCurrent()) return null;
            if (!response.ok) throw new Error('Không tải được nhật ký sự kiện.');
            const page = await response.json();
            if (!isCurrent()) return null;
            if (!summary) summary = page;
            if (!Array.isArray(page[listKey]) || page[totalKey] !== summary[totalKey] ||
                (!page[listKey].length && rows.length < summary[totalKey])) {
                throw new Error('Dữ liệu đã thay đổi. Hãy tải lại nhật ký.');
            }
            rows.push(...page[listKey]);
        } while (rows.length < summary[totalKey]);
        return { ...summary, [listKey]: rows };
    }

    function fetchEventPages(base, isCurrent = () => true) {
        return fetchPages(base, 'events', 'total_events', isCurrent);
    }

    function fetchRequestPages(base, isCurrent = () => true) {
        return fetchPages(base, 'items', 'total', isCurrent);
    }

    function timelineDayCounts(start, end, events, requests) {
        const counts = new Map();
        function count(timestamp) {
            const day = policyDay(parseUtcDate(timestamp));
            if (day >= start && day <= end) counts.set(day, (counts.get(day) || 0) + 1);
        }
        events.forEach(event => count(event.timestamp));
        requests.forEach(request => count(request.created_at));
        return counts;
    }

    function groupTimelineQueries(events) {
        const groups = new Map();
        const rows = [];
        for (const event of events) {
            if (event.event_type !== 'domain_query' || Number(event.duration_sec) > 0) {
                rows.push(event);
                continue;
            }
            const minute = Math.floor(parseUtcDate(event.timestamp).getTime() / 60000);
            const key = JSON.stringify([minute, event.device_id, event.policy_id, event.subject]);
            const existing = groups.get(key);
            if (existing) {
                existing.queryCount++;
            } else {
                const row = { ...event, queryCount: 1 };
                groups.set(key, row);
                rows.push(row);
            }
        }
        return rows;
    }

    function formatTimestamp(isoString) {
        if (!isoString) {
            return '—';
        }
        const raw = String(isoString);
        const parsed = parseUtcDate(raw);
        if (Number.isNaN(parsed.getTime())) {
            return raw.slice(0, 19).replace('T', ' ');
        }
        return policyClock(parsed).toLocaleString('vi-VN', {
            timeZone: 'UTC',
            hour12: false,
            year: 'numeric',
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit'
        });
    }

    function formatMinutes(minVal) {
        const m = Math.max(0, Number(minVal) || 0);
        if (m >= 60) {
            const hours = Math.floor(m / 60);
            const rem = Math.round(m % 60);
            return rem > 0 ? hours + ' giờ ' + rem + ' phút' : hours + ' giờ';
        }
        return Math.round(m) + ' phút';
    }

    function formatShortDuration(minVal) {
        const m = Math.max(0, Number(minVal) || 0);
        if (m > 0 && m < 1) {
            return Math.round(m * 60) + ' giây';
        }
        const totalMin = Math.round(m);
        if (totalMin >= 60) {
            const h = Math.floor(totalMin / 60);
            const rem = totalMin % 60;
            return rem > 0 ? h + 'g ' + rem + 'p' : h + 'g 00p';
        }
        return totalMin + 'p';
    }

    function applyRoleNavigation(role) {
        const isChildView = role === 'child-view';
        document.querySelectorAll('[data-nav-role="parent"]').forEach((el) => {
            el.classList.toggle('hidden', isChildView);
        });
        document.querySelectorAll('[data-nav-role="parent-only"]').forEach((el) => {
            el.classList.toggle('hidden', isChildView);
        });
        const roleBadge = document.getElementById('nav-role-badge');
        if (roleBadge) {
            roleBadge.textContent = isChildView ? 'Góc của bé' : 'Phụ huynh';
            roleBadge.classList.toggle('role-child', isChildView);
        }
    }

    function initMobileDrawer() {
        const userMenu = document.getElementById('user-account-menu');
        if (userMenu && userMenu.dataset.bound !== '1') {
            userMenu.dataset.bound = '1';
            document.addEventListener('click', (ev) => {
                if (userMenu.open && !userMenu.contains(ev.target)) {
                    userMenu.open = false;
                }
            });
            userMenu.querySelectorAll('a').forEach((a) => {
                a.addEventListener('click', () => {
                    userMenu.open = false;
                });
            });
        }

        const toggleBtn = document.getElementById('mobile-menu-toggle');
        const drawer = document.getElementById('mobile-drawer');
        if (!toggleBtn || !drawer || toggleBtn.dataset.bound === '1') {
            return;
        }
        toggleBtn.dataset.bound = '1';
        toggleBtn.addEventListener('click', () => {
            const nextOpen = !drawer.classList.contains('open');
            drawer.classList.toggle('open', nextOpen);
            toggleBtn.setAttribute('aria-expanded', String(nextOpen));
        });
        drawer.querySelectorAll('a').forEach((link) => {
            link.addEventListener('click', () => {
                drawer.classList.remove('open');
                toggleBtn.setAttribute('aria-expanded', 'false');
            });
        });
    }

    async function updateNavbarPendingBadge(childId) {
        const badge = document.getElementById('nav-pending-badge');
        if (!badge) {
            return 0;
        }
        try {
            const qs = childId ? '?status=pending&limit=1&child_id=' + encodeURIComponent(childId) : '?status=pending&limit=1';
            const res = await apiFetch('/api/v1/requests' + qs);
            if (!res.ok) {
                return 0;
            }
            const data = await res.json();
            const total = Number(data && data.total ? data.total : 0);
            badge.textContent = String(total);
            badge.classList.toggle('hidden', total <= 0);
            return total;
        } catch (_err) {
            return 0;
        }
    }

    function bindLogoutButton(buttonId, wsClientGetter) {
        const performLogout = async () => {
            try {
                const res = await apiFetch('/api/v1/auth/logout', { method: 'POST' });
                if (!res.ok && res.status !== 401) {
                    showToast('Đăng xuất thất bại (HTTP ' + res.status + ').', 'error');
                    return;
                }
            } catch (_err) {
                showToast('Không thể kết nối máy chủ khi đăng xuất.', 'error');
                return;
            }
            global.sessionStorage.removeItem(TOKEN_KEY);
            global.localStorage.removeItem(CHILD_STORAGE_KEY);
            if (typeof wsClientGetter === 'function') {
                const ws = wsClientGetter();
                if (ws && typeof ws.disconnect === 'function') {
                    ws.disconnect();
                }
            }
            global.location.replace('/dashboard/login');
        };

        const btn = document.getElementById(buttonId || 'logout-btn');
        if (btn && btn.dataset.bound !== '1') {
            btn.dataset.bound = '1';
            btn.addEventListener('click', performLogout);
        }
        const mobileBtn = document.getElementById('mobile-logout-btn');
        if (mobileBtn && mobileBtn.dataset.bound !== '1') {
            mobileBtn.dataset.bound = '1';
            mobileBtn.addEventListener('click', performLogout);
        }
    }

    function initNavigationShell(user, wsClientGetter, childId) {
        initMobileDrawer();
        bindLogoutButton('logout-btn', wsClientGetter);
        if (user) {
            applyRoleNavigation(user.role);
            const emailStr = String(user.email || '');
            const displayName = String(user.full_name || '').trim() || emailStr.split('@')[0] || 'Tài khoản';
            const emailBadge = document.getElementById('parent-email-badge');
            if (emailBadge) {
                emailBadge.textContent = emailStr;
                emailBadge.classList.toggle('hidden', !emailStr);
            }
            const menuHead = document.getElementById('user-menu-head');
            if (menuHead) {
                menuHead.classList.toggle('hidden', !emailStr);
            }
            const shortLabel = document.getElementById('user-short-label');
            if (shortLabel) {
                shortLabel.textContent = displayName;
            }
            const avatarDot = document.getElementById('user-avatar-initial');
            if (avatarDot) {
                avatarDot.textContent = displayName.charAt(0).toUpperCase() || 'P';
            }
            const mobileEmail = document.getElementById('mobile-email-display');
            if (mobileEmail) {
                mobileEmail.textContent = emailStr;
            }
        }
        updateNavbarPendingBadge(childId);
    }

    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', initMobileDrawer);
        } else {
            initMobileDrawer();
        }
    }

    // Limit the initial view only. Filters and pagination still use the full result.
    function renderCompactList(button, items, query, render) {
        const limit = 10;
        const canExpand = items.length > limit;
        let expanded = canExpand && button.dataset.query === query &&
            button.getAttribute('aria-expanded') === 'true';
        button.dataset.query = query;
        button.classList.toggle('hidden', !canExpand);

        function update() {
            button.setAttribute('aria-expanded', String(expanded));
            if (canExpand) {
                button.textContent = expanded ? 'Thu gọn' : 'Xem thêm ' + (items.length - limit) + ' mục';
            }
            render(expanded ? items : items.slice(0, limit));
        }

        button.onclick = () => {
            expanded = !expanded;
            update();
            if (!expanded) button.scrollIntoView({ block: 'nearest' });
        };
        update();
    }

    global.OGKCommon = {
        renderCompactList,
        TOKEN_KEY,
        CHILD_STORAGE_KEY,
        CATEGORY_ORDER,
        CATEGORY_META,
        toSecondLevelDomain,
        classifySubject,
        getSavedChildId,
        persistSelectedChildId,
        showToast,
        getCsrfToken,
        refreshSession,
        refreshSessionToken,
        apiFetch,
        extractErrorMessage,
        policyOffset,
        policyClock,
        policyDay,
        fetchEventPages,
        fetchRequestPages,
        timelineDayCounts,
        groupTimelineQueries,
        parseUtcDate,
        formatTimestamp,
        formatMinutes,
        formatShortDuration,
        applyRoleNavigation,
        initMobileDrawer,
        updateNavbarPendingBadge,
        bindLogoutButton,
        initNavigationShell
    };
})(window);
