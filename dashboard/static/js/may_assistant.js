/**
 * OpenGuard Kids (OGK) — Trợ lý "Bạn Mây" (Dual-Persona + Action-Driven Spotlight Tour + Scaffolding/Fading)
 * Security: Strict DOM API & textContent only — never inject untrusted data into innerHTML.
 */
(function initOgkMayAssistant(global) {
    'use strict';

    const STORAGE_KEYS = {
        PARENT_TOUR_DONE: 'ogk_may_tour_parent_done',
        CHILD_TOUR_DONE: 'ogk_may_tour_child_done',
        PARENT_COLLAPSED: 'ogk_may_parent_collapsed'
    };

    const VALID_MOODS = new Set(['hello', 'happy', 'soon', 'rest', 'sent', 'unsaved', 'radar']);

    function readStorage(key) {
        try {
            if (global.localStorage && typeof global.localStorage.getItem === 'function') {
                return global.localStorage.getItem(key);
            }
        } catch (_err) {
            // Ignore storage errors
        }
        return null;
    }

    function writeStorage(key, val) {
        try {
            if (global.localStorage && typeof global.localStorage.setItem === 'function') {
                global.localStorage.setItem(key, String(val));
            }
        } catch (_err) {
            // Ignore storage errors
        }
    }

    function computeFamiliarity(ctx) {
        const persona = resolvePersona(ctx);
        if (persona === 'child') {
            return Boolean(
                readStorage(STORAGE_KEYS.CHILD_TOUR_DONE) === '1' ||
                Number(ctx.myRequestsCount || 0) > 0
            );
        }
        const tourDone = readStorage(STORAGE_KEYS.PARENT_TOUR_DONE) === '1';
        const manuallyCollapsed = readStorage(STORAGE_KEYS.PARENT_COLLAPSED) === '1';
        const apiExperienced = Number(ctx.devicesCount) > 0 || Number(ctx.policyVersion) > 1;
        return Boolean(tourDone || manuallyCollapsed || apiExperienced);
    }

    function resolvePersona(ctx) {
        const page = String((ctx && ctx.page) || '');
        const role = String((ctx && ctx.user && ctx.user.role) || '');
        if (page === 'child_view' || page === 'block' || role === 'child-view') {
            return 'child';
        }
        return 'parent';
    }

    function evaluatePersonaAndState(ctx) {
        const state = ctx || {};
        const persona = resolvePersona(state);
        const page = String(state.page || 'dashboard');

        if (persona === 'child') {
            if (state.justSentRequest) {
                return {
                    persona: 'child',
                    mood: 'sent',
                    badgeText: 'Bạn Mây · Đồng hành',
                    statePillText: 'Đã gửi ba mẹ',
                    statePillClass: 'pill pill-safe',
                    title: 'Lời nhắn đã bay tới ba mẹ rồi!',
                    message: 'Mây đã chuyển lời nhắn lễ phép của em tới ba mẹ. Khi ba mẹ đồng ý, thời gian hoặc trang học tập sẽ tự mở lại ngay nhé!'
                };
            }
            if (page === 'block') {
                const rem = typeof state.remainingMinutes === 'number' ? state.remainingMinutes : null;
                if (rem !== null && rem > 0 && rem < 15 && !state.isCurfew) {
                    return {
                        persona: 'child',
                        mood: 'soon',
                        badgeText: 'Bạn Mây · Đồng hành',
                        statePillText: 'Còn dưới 15p',
                        statePillClass: 'pill pill-warn',
                        title: 'Mục này đang tạm khóa · Sắp hết giờ hôm nay',
                        message: 'Trang hoặc phần mềm này đang được tạm giữ lại và thời gian hôm nay còn dưới 15 phút. Nếu cần cho bài học, em hãy bấm Báo chặn nhầm để nhắn ba mẹ nhé!'
                    };
                }
                return {
                    persona: 'child',
                    mood: 'rest',
                    badgeText: 'Bạn Mây · Đồng hành',
                    statePillText: 'Giờ nghỉ ngơi',
                    statePillClass: 'pill pill-primary',
                    title: 'Đã đến lúc cho đôi mắt nghỉ ngơi một chút',
                    message: 'Màn hình đang tạm khóa theo lịch hoặc hạn mức gia đình. Em hãy đứng dậy vươn vai, uống ngụm nước hoặc gửi lời nhắn lễ phép bên dưới nếu cần làm nốt bài tập nhé!'
                };
            }
            if (page === 'requests') {
                return {
                    persona: 'child',
                    mood: Number(state.pendingRequestsCount || 0) > 0 ? 'sent' : 'hello',
                    badgeText: 'Bạn Mây · Đồng hành',
                    statePillText: 'Góc của bé',
                    statePillClass: 'pill pill-safe',
                    title: 'Theo dõi lời nhắn gửi ba mẹ',
                    message: Number(state.pendingRequestsCount || 0) > 0
                        ? 'Em đang có ' + state.pendingRequestsCount + ' lời nhắn chờ ba mẹ xem. Khi ba mẹ trả lời, kết quả sẽ hiện rõ ngay bên dưới.'
                        : 'Ở đây em có thể xem lại phản hồi của ba mẹ hoặc gửi lời nhắn mới khi cần thêm thời gian học tập.'
                };
            }
            if (page === 'domains') {
                return {
                    persona: 'child',
                    mood: 'happy',
                    badgeText: 'Bạn Mây · Đồng hành',
                    statePillText: 'Minh bạch NT5',
                    statePillClass: 'pill pill-safe',
                    title: 'Danh sách trang web an toàn của em',
                    message: 'Em và ba mẹ cùng xem chung danh mục trang web này. Nếu có trang học tập bị chặn nhầm, em qua Góc của bé để nhắn ba mẹ mở nhé!'
                };
            }
            const rem = typeof state.remainingMinutes === 'number' ? state.remainingMinutes : null;
            if (state.isCurfew || (rem !== null && rem <= 0)) {
                return {
                    persona: 'child',
                    mood: 'rest',
                    badgeText: 'Bạn Mây · Đồng hành',
                    statePillText: 'Giờ nghỉ',
                    statePillClass: 'pill pill-primary',
                    title: state.isCurfew ? 'Đang trong khung giờ nghỉ theo lịch tuần' : 'Hôm nay em đã dùng hết hạn mức rồi',
                    message: state.isCurfew
                        ? 'Đã đến khung giờ nghỉ ngơi của gia đình. Em thư giãn mắt nhé, hoặc nhắn cho ba mẹ nếu có bài tập gấp.'
                        : 'Đôi mắt cần được nghỉ ngơi để nạp lại năng lượng! Nếu đang dở bài tập trên lớp, em có thể gửi lời nhắn xin thêm ít phút bên dưới.'
                };
            }
            if (rem !== null && rem > 0 && rem < 15) {
                return {
                    persona: 'child',
                    mood: 'soon',
                    badgeText: 'Bạn Mây · Đồng hành',
                    statePillText: 'Sắp hết giờ',
                    statePillClass: 'pill pill-warn',
                    title: 'Chỉ còn ' + Math.max(1, Math.round(rem)) + ' phút nữa — nhớ lưu bài nhé!',
                    message: 'Mây cầm đồng hồ nhắc nhẹ để em kịp lưu tài liệu đang làm dở hoặc nhắn xin ba mẹ thêm giờ trước khi máy tự khóa.'
                };
            }
            if (Number(state.usedMinutes || 0) > 0) {
                return {
                    persona: 'child',
                    mood: 'happy',
                    badgeText: 'Bạn Mây · Đồng hành',
                    statePillText: 'Đang học vui',
                    statePillClass: 'pill pill-safe',
                    title: 'Mây đồng hành cùng em hôm nay',
                    message: 'Mọi con số trên trang đều minh bạch hai chiều. Cứ mỗi 20 phút nhìn màn hình, em nhớ nhìn xa 6 mét trong 20 giây cho khỏe mắt nhé!'
                };
            }
            return {
                persona: 'child',
                mood: 'hello',
                badgeText: 'Bạn Mây · Đồng hành',
                statePillText: 'Xin chào',
                statePillClass: 'pill pill-primary',
                title: 'Chào em! Mình cùng xem hoạt động hôm nay nhé',
                message: computeFamiliarity(state) ? 'Em có thể xem thời gian còn lại và nhắn cho ba mẹ ngay bên dưới.' : 'Nếu mới làm quen, em bấm "Làm cùng Mây (4 bước)" để biết hệ thống ghi nhận gì và cách nhắn cho ba mẹ nhé.'
            };
        }

        // Parent Coordinator Persona
        if (state.hasUnsavedChanges) {
            return {
                persona: 'parent',
                mood: 'unsaved',
                badgeText: 'Bạn Mây',
                statePillText: 'Chưa lưu',
                statePillClass: 'pill pill-warn',
                title: 'Chính sách lịch tuần đang có thay đổi chưa lưu',
                message: state.unsavedSummary
                    ? state.unsavedSummary + ' — Hãy bấm "Lưu thay đổi" hoặc "Lưu & Đồng bộ" để áp dụng.'
                    : 'Phụ huynh vừa chỉnh lịch tuần hoặc hạn mức ngày. Hãy bấm Lưu thay đổi để ký HMAC-SHA256 và đồng bộ xuống máy con.'
            };
        }
        if (state.pairing) {
            return {
                persona: 'parent', mood: 'radar', badgeText: 'Bạn Mây',
                statePillText: 'Chờ ghép máy', statePillClass: 'pill pill-warn',
                title: 'Nhập mã PIN trên máy của con',
                message: 'Mây sẽ báo khi máy mới xuất hiện trong danh sách thiết bị.'
            };
        }
        if (state.dataReady && Number(state.childrenCount || 0) === 0) {
            return {
                persona: 'parent',
                mood: 'hello',
                badgeText: 'Bạn Mây',
                statePillText: 'Thiết lập mới',
                statePillClass: 'pill pill-info',
                title: 'Chưa có hồ sơ trẻ — Bắt đầu chỉ với 5 bước ngắn',
                message: 'Phụ huynh hãy tạo hồ sơ đầu tiên cho bé, hoặc bấm "Làm cùng Mây (5 bước)" để Mây dẫn từng thao tác từ tạo hồ sơ tới ghép máy và lưu lịch tuần.'
            };
        }
        if (Number(state.pendingRequestsCount || 0) > 0) {
            return {
                persona: 'parent',
                mood: 'soon',
                badgeText: 'Bạn Mây',
                statePillText: state.pendingRequestsCount + ' yêu cầu mới',
                statePillClass: 'pill pill-warn',
                title: 'Có ' + state.pendingRequestsCount + ' yêu cầu từ con đang chờ phản hồi',
                message: page === 'requests'
                    ? 'Phụ huynh có thể điều chỉnh số phút thưởng hoặc kèm lời nhắn khích lệ trước khi bấm Phê duyệt / Từ chối.'
                    : 'Con vừa gửi lời nhắn xin thêm giờ hoặc báo chặn nhầm. Phụ huynh có thể duyệt nhanh ngay tại biểu ngữ ưu tiên.'
            };
        }
        if (state.dataReady && Number(state.devicesCount || 0) === 0 && page !== 'domains') {
            return {
                persona: 'parent',
                mood: 'radar',
                badgeText: 'Bạn Mây',
                statePillText: 'Chưa ghép máy',
                statePillClass: 'pill pill-neutral',
                title: 'Hồ sơ này chưa ghép nối máy tính Windows của bé',
                message: 'Mở mục Cài đặt để tạo mã PIN 8 số (hiệu lực 10 phút) rồi nhập vào Agent trên máy con để bắt đầu đồng bộ chính sách.'
            };
        }
        if (Number(state.devicesCount || 0) > 0 && state.wsStatus && state.wsStatus !== 'CONNECTED') {
            return {
                persona: 'parent',
                mood: 'radar',
                badgeText: 'Bạn Mây',
                statePillText: 'Chờ WebSocket',
                statePillClass: 'pill pill-warn',
                title: 'Đang chờ máy tính của con nối kênh thời gian thực',
                message: 'Trạng thái kênh lệnh: ' + state.wsStatus + '. Các thay đổi lịch và hạn mức vẫn được lưu bền vững để tự đồng bộ ngay khi máy con trực tuyến.'
            };
        }
        if (page === 'domains') {
            return {
                persona: 'parent',
                mood: 'happy',
                badgeText: 'Bạn Mây',
                statePillText: 'Sẵn sàng',
                statePillClass: 'pill pill-safe',
                title: 'Quản lý tên miền DNS & ứng dụng theo hồ sơ',
                message: 'Mẹo nhanh: Cuộn xuống mục Kiểm soát Ứng dụng để chạm chọn ngay từ danh sách phần mềm bé vừa mở mà không cần tra mã SHA-256.'
            };
        }
        if (page === 'requests') {
            return {
                persona: 'parent',
                mood: 'happy',
                badgeText: 'Bạn Mây',
                statePillText: state.wsStatus === 'CONNECTED' ? 'Trực tuyến' : 'Sẵn sàng',
                statePillClass: 'pill pill-safe',
                title: 'Không có yêu cầu nào tồn đọng',
                message: 'Khi bé gửi yêu cầu xin thêm giờ hoặc báo chặn nhầm từ máy tính, thông báo sẽ hiện tức thì tại đây.'
            };
        }
        return {
            persona: 'parent',
            mood: 'happy',
            badgeText: 'Bạn Mây',
            statePillText: 'Trực tuyến',
            statePillClass: 'pill pill-safe',
            title: 'Thiết bị trực tuyến & chính sách đang đồng bộ ổn định',
            message: 'Ba mẹ có thể xem báo cáo tóm tắt hoặc di chuột lên một lịch mẫu để xem trước các khung giờ sử dụng máy.'
        };
    }

    // Live Singleton Controller for Browser Pages
    const controller = {
        ctx: {
            page: 'dashboard',
            user: null,
            dataReady: false,
            childrenCount: 0,
            devicesCount: 0,
            policyVersion: 1,
            pendingRequestsCount: 0,
            totalRequestsCount: 0,
            myRequestsCount: 0,
            wsStatus: '',
            hasUnsavedChanges: false,
            unsavedSummary: '',
            remainingMinutes: null,
            usedMinutes: 0,
            isCurfew: false,
            justSentRequest: false
        },
        // No preference means the assistant can adapt to first-time users.
        parentCollapsed: readStorage(STORAGE_KEYS.PARENT_COLLAPSED),
        tourActive: false,
        tourType: null,
        tourStepIndex: 0,
        tourSteps: [],
        tourReturnFocusEl: null,
        spotlightEl: null,
        backdropEl: null,
        backdropPathEl: null,
        popoverEl: null,
        currentGeom: null,
        hasPositionedOnce: false,
        animRafId: 0,
        scrollRafId: 0,
        viewportRafId: 0,
        tourCleanups: [],
        boundGlobal: false
    };

    function setMascotMood(mood) {
        if (typeof document === 'undefined' || typeof document.getElementById !== 'function') {
            return;
        }
        const safeMood = VALID_MOODS.has(mood) ? mood : 'hello';
        const mayEl = document.getElementById('may');
        if (mayEl && mayEl.dataset) {
            mayEl.dataset.mood = safeMood;
        }
    }

    function renderAssistantDom() {
        if (typeof document === 'undefined' || typeof document.getElementById !== 'function') {
            return;
        }
        const evaluated = evaluatePersonaAndState(controller.ctx);
        const familiar = computeFamiliarity(controller.ctx);
        setMascotMood(evaluated.mood);

        const host = document.getElementById('may-assistant-host');
        if (host) {
            host.dataset.persona = evaluated.persona;
            const expandedCard = document.getElementById('may-expanded-card');
            const compactBar = document.getElementById('may-compact-bar');

            const shouldCollapse = Boolean(
                evaluated.persona === 'parent' &&
                (controller.parentCollapsed === '1' ||
                    (controller.parentCollapsed !== '0' && controller.ctx.dataReady && familiar))
            );
            host.classList.toggle('is-faded', shouldCollapse);
            if (expandedCard) {
                expandedCard.classList.toggle('hidden', shouldCollapse);
            }
            if (compactBar) {
                compactBar.classList.toggle('hidden', !shouldCollapse);
            }

            const badge = document.getElementById('may-persona-badge');
            if (badge) {
                badge.textContent = evaluated.badgeText;
            }
            const statePill = document.getElementById('may-state-pill');
            if (statePill) {
                statePill.className = evaluated.statePillClass;
                statePill.textContent = evaluated.statePillText;
                statePill.classList.toggle('hidden', !evaluated.statePillText);
            }
            const titleEl = document.getElementById('may-speech-title');
            if (titleEl) {
                titleEl.textContent = evaluated.title;
            }
            const textEl = document.getElementById('may-speech-text');
            if (textEl) {
                textEl.textContent = evaluated.message;
            }
            const tourStartBtn = document.getElementById('may-tour-start-btn');
            if (tourStartBtn) {
                tourStartBtn.textContent = evaluated.persona === 'child'
                    ? '☁️ Làm cùng Mây (4 bước)'
                    : '☁️ Làm cùng Mây (5 bước)';
            }
            const menuStatus = document.getElementById('may-ondemand-status');
            if (menuStatus) {
                menuStatus.textContent = evaluated.title;
            }

            const nudge = document.getElementById('may-unsaved-nudge');
            if (nudge) {
                if (shouldCollapse && controller.ctx.hasUnsavedChanges) {
                    nudge.textContent = '☁️ Mây nhắc: Có thay đổi lịch tuần chưa lưu!';
                    nudge.classList.remove('hidden');
                } else {
                    nudge.textContent = '';
                    nudge.classList.add('hidden');
                }
            }
            return;
        }

        // Child View or Block standalone companion message slots
        const childSpeech = document.getElementById('may-child-speech');
        if (childSpeech) {
            childSpeech.textContent = evaluated.message;
        }
        const childTourBtn = document.getElementById('may-child-tour-btn');
        if (childTourBtn) {
            childTourBtn.textContent = familiar
                ? '☁️ Xem lại hướng dẫn (4 bước)'
                : '☁️ Làm cùng Mây (4 bước)';
        }
        const blockSpeech = document.getElementById('may-block-speech');
        if (blockSpeech) {
            blockSpeech.textContent = evaluated.message;
        }
    }

    function closeOndemandMenu(restoreFocus) {
        if (typeof document === 'undefined' || typeof document.getElementById !== 'function') {
            return;
        }
        const menu = document.getElementById('may-ondemand-menu');
        const pill = document.getElementById('may-compact-pill');
        if (menu && !menu.classList.contains('hidden')) {
            menu.classList.add('hidden');
            if (pill) {
                pill.setAttribute('aria-expanded', 'false');
                if (restoreFocus && typeof pill.focus === 'function') {
                    pill.focus();
                }
            }
        }
    }

    function switchParentDashboardView(viewName) {
        if (typeof document === 'undefined') {
            return;
        }
        const hashMap = {
            overview: '#overview-section',
            schedule: '#schedule-section',
            settings: '#settings-section'
        };
        const targetHash = hashMap[viewName] || '#overview-section';
        const hashChanged = Boolean(global.location && global.location.hash !== targetHash);
        const dash = document.getElementById('parent-dashboard');
        if (dash && dash.dataset && dash.dataset.view !== viewName) {
            dash.dataset.view = viewName;
        }
        if (hashChanged) {
            if (global.history && typeof global.history.replaceState === 'function') {
                const nextUrl = (global.location.pathname || '') + (global.location.search || '') + targetHash;
                global.history.replaceState(global.history.state, '', nextUrl);
                if (typeof global.dispatchEvent === 'function' && typeof Event === 'function') {
                    global.dispatchEvent(new Event('hashchange'));
                }
            } else {
                global.location.hash = targetHash;
            }
        }
    }

    function buildParentTourSteps() {
        return [
            {
                id: 'p1_profile',
                title: 'Chọn hoặc tạo hồ sơ cho bé',
                desc: 'Chọn hồ sơ bé ở danh sách đầu trang, hoặc bấm "+ Thêm bé" để điền tên và độ tuổi tạo hồ sơ đầu tiên.',
                nextLabel: () => (Number(controller.ctx.childrenCount || 0) > 0 ? 'Dùng hồ sơ này →' : 'Tạo hồ sơ trước'),
                canManualNext: () => Number(controller.ctx.childrenCount || 0) > 0,
                prepare: () => {
                    switchParentDashboardView('overview');
                },
                getTarget: () => {
                    const form = document.getElementById('add-child-form');
                    const formVisible = Boolean(
                        form &&
                        !form.classList.contains('hidden') &&
                        (!global.getComputedStyle || global.getComputedStyle(form).display !== 'none')
                    );
                    if (formVisible) {
                        return form;
                    }
                    return document.querySelector('.selector-inline') || document.getElementById('child-select');
                }
            },
            {
                id: 'p2_pin',
                title: 'Đặt tên máy & Tạo mã PIN kết nối',
                desc: 'Tại mục Cài đặt, đặt tên dễ nhớ cho máy tính của bé (vd: Laptop Học Tập) rồi bấm "Tạo mã PIN".',
                nextLabel: () => (Number(controller.ctx.devicesCount || 0) > 0 ? 'Đã có thiết bị →' : 'Bỏ qua bước PIN →'),
                canManualNext: () => true,
                prepare: () => {
                    switchParentDashboardView('settings');
                },
                getTarget: () => document.getElementById('pin-form') || document.getElementById('btn-generate-pin')
            },
            {
                id: 'p3_pair',
                title: 'Sao chép mã PIN ghép Windows Agent',
                desc: 'Bấm "Sao chép" mã PIN 8 số để nhập trên máy tính của con. Nếu chưa mở máy con ngay, bạn vẫn có thể bấm "Tiếp tục chọn lịch".',
                nextLabel: () => 'Tiếp tục chọn lịch →',
                canManualNext: () => true,
                prepare: () => {
                    switchParentDashboardView('settings');
                },
                getTarget: () => {
                    const box = document.getElementById('pin-result-box');
                    if (box && !box.classList.contains('hidden')) {
                        return box;
                    }
                    return document.querySelector('#settings-section .card') || document.getElementById('settings-section');
                }
            },
            {
                id: 'p4_schedule',
                title: 'Xem thử kịch bản & Chỉnh Lịch tuần 7×48',
                desc: 'Rê chuột (hoặc nhấn Tab) lên các nút kịch bản mẫu như "Ngày đi học", "Giờ ngủ" để xem bóng mờ trước khi chọn, hoặc chỉnh hạn mức phút/ngày.',
                nextLabel: () => 'Sang bước Lưu →',
                canManualNext: () => true,
                prepare: () => {
                    switchParentDashboardView('schedule');
                },
                getTarget: () => (
                    document.querySelector('#schedule-tour-target .preset-group') ||
                    document.querySelector('#schedule-section .matrix-toolbar') ||
                    document.getElementById('schedule-section')
                )
            },
            {
                id: 'p5_save',
                title: 'Lưu thay đổi để ký & đồng bộ chính sách',
                desc: 'Bấm nút "Lưu thay đổi" (hoặc "Lưu & Đồng bộ" ở thanh nhắc cuối trang) để ký HMAC-SHA256 và hoàn tất thiết lập!',
                nextLabel: () => '',
                canManualNext: () => false,
                prepare: () => {
                    switchParentDashboardView('schedule');
                },
                getTarget: () => document.getElementById('btn-save-policy') || document.getElementById('schedule-section')
            }
        ];
    }

    function buildChildTourSteps() {
        return [
            {
                id: 'c1_quota',
                title: 'Xem đồng hồ thời gian còn lại hôm nay',
                desc: 'Thanh tiến độ cho biết hôm nay em đã dùng bao nhiêu phút. Khi còn dưới 15 phút, Mây sẽ cầm đồng hồ nhắc em lưu bài trước khi nghỉ nhé!',
                nextLabel: () => 'Tiếp theo →',
                canManualNext: () => true,
                prepare: () => {},
                getTarget: () => document.getElementById('cv-quota-box') || document.querySelector('.child-hero-card')
            },
            {
                id: 'c2_transparency',
                title: 'Hộp minh bạch: Hệ thống ghi nhận gì về em?',
                desc: 'Em hoàn toàn yên tâm: ứng dụng chỉ đếm số phút và tên phần mềm/trang web chính, KHÔNG bao giờ đọc tin nhắn, chụp màn hình hay bật micro.',
                nextLabel: () => 'Tiếp theo →',
                canManualNext: () => true,
                prepare: () => {},
                getTarget: () => document.getElementById('transparency-section')
            },
            {
                id: 'c3_pick_type',
                title: 'Chọn Xin thêm giờ hoặc Báo chặn nhầm',
                desc: 'Hãy thử bấm chọn tab "Xin thêm giờ" / "Báo chặn nhầm" hoặc chạm vào mức thời gian nhanh (+10, +15, +30 phút).',
                nextLabel: () => 'Tiếp theo →',
                canManualNext: () => true,
                prepare: () => {},
                getTarget: () => (
                    document.getElementById('cv-tour-request-choice') ||
                    document.getElementById('cv-tab-more-time')
                )
            },
            {
                id: 'c4_send_note',
                title: 'Chọn lời nhắn lịch sự & gửi cho ba mẹ',
                desc: 'Chạm vào một gợi ý lời nhắn lễ phép (hoặc tự viết lý do) rồi bấm "Gửi lời nhắn cho ba mẹ" để Mây chuyển thư đi nhé!',
                nextLabel: () => '',
                canManualNext: () => false,
                prepare: () => {},
                getTarget: () => (
                    document.getElementById('cv-tour-submit-area') ||
                    document.getElementById('cv-req-submit')
                )
            }
        ];
    }

    function prefersReducedMotion() {
        return Boolean(
            global.matchMedia &&
            global.matchMedia('(prefers-reduced-motion: reduce)').matches
        );
    }

    function cancelOverlayAnimations() {
        const caf = typeof global.cancelAnimationFrame === 'function'
            ? (id) => global.cancelAnimationFrame(id)
            : (id) => global.clearTimeout(id);
        if (controller.animRafId) {
            caf(controller.animRafId);
            controller.animRafId = 0;
        }
        if (controller.scrollRafId) {
            caf(controller.scrollRafId);
            controller.scrollRafId = 0;
        }
        if (controller.viewportRafId) {
            caf(controller.viewportRafId);
            controller.viewportRafId = 0;
        }
    }

    function requestFrame(cb) {
        if (typeof global.requestAnimationFrame === 'function') {
            return global.requestAnimationFrame(cb);
        }
        return global.setTimeout(() => cb(Date.now()), 16);
    }

    function buildBackdropCutoutPath(vw, vh, x, y, w, h, r) {
        const outer = 'M0,0H' + vw + 'V' + vh + 'H0Z';
        if (w <= 0 || h <= 0) {
            return outer;
        }
        const cr = Math.max(0, Math.min(r, w / 2, h / 2));
        return (
            outer +
            'M' + (x + cr) + ',' + y +
            'H' + (x + w - cr) +
            'A' + cr + ',' + cr + ',0,0,1,' + (x + w) + ',' + (y + cr) +
            'V' + (y + h - cr) +
            'A' + cr + ',' + cr + ',0,0,1,' + (x + w - cr) + ',' + (y + h) +
            'H' + (x + cr) +
            'A' + cr + ',' + cr + ',0,0,1,' + x + ',' + (y + h - cr) +
            'V' + (y + cr) +
            'A' + cr + ',' + cr + ',0,0,1,' + (x + cr) + ',' + y + 'Z'
        );
    }

    function ensureSpotlightElements() {
        if (!controller.backdropEl && typeof document.createElementNS === 'function') {
            const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            svg.setAttribute('id', 'may-spotlight-backdrop');
            svg.setAttribute('class', 'may-spotlight-backdrop hidden');
            svg.setAttribute('aria-hidden', 'true');
            const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
            path.setAttribute('fill', 'rgba(22, 20, 44, 0.44)');
            path.setAttribute('fill-rule', 'evenodd');
            svg.appendChild(path);
            document.body.appendChild(svg);
            controller.backdropEl = svg;
            controller.backdropPathEl = path;
        }
        if (!controller.spotlightEl) {
            const ring = document.createElement('div');
            ring.id = 'may-spotlight-ring';
            ring.className = 'may-spotlight-ring hidden';
            ring.setAttribute('aria-hidden', 'true');
            document.body.appendChild(ring);
            controller.spotlightEl = ring;
        }
        if (!controller.popoverEl) {
            const pop = document.createElement('div');
            pop.id = 'may-tour-popover';
            pop.className = 'may-tour-popover hidden';
            pop.setAttribute('role', 'dialog');
            pop.tabIndex = -1;
            pop.setAttribute('aria-describedby', 'may-tour-title may-tour-desc');
            pop.setAttribute('aria-modal', 'false');
            pop.setAttribute('aria-label', 'Hướng dẫn Làm cùng Mây');

            const head = document.createElement('div');
            head.className = 'may-tour-head';
            const stepPill = document.createElement('span');
            stepPill.id = 'may-tour-step-pill';
            stepPill.className = 'may-tour-step-pill';
            const dots = document.createElement('div');
            dots.id = 'may-tour-dots';
            dots.className = 'may-tour-dots';
            dots.setAttribute('aria-hidden', 'true');
            head.appendChild(stepPill);
            head.appendChild(dots);

            const title = document.createElement('h4');
            title.id = 'may-tour-title';
            title.className = 'may-tour-title';

            const desc = document.createElement('p');
            desc.id = 'may-tour-desc';
            desc.className = 'may-tour-desc';
            desc.setAttribute('aria-live', 'polite');

            const feedback = document.createElement('div');
            feedback.id = 'may-tour-feedback';
            feedback.className = 'may-tour-feedback hidden';
            feedback.setAttribute('aria-live', 'polite');

            const controls = document.createElement('div');
            controls.className = 'may-tour-controls';

            const skipBtn = document.createElement('button');
            skipBtn.type = 'button';
            skipBtn.id = 'may-tour-skip-btn';
            skipBtn.className = 'btn btn-outline btn-xs btn-pill';
            skipBtn.textContent = 'Bỏ qua (Esc)';
            skipBtn.addEventListener('click', () => stopTour({ skipped: true }));

            const navGroup = document.createElement('div');
            navGroup.className = 'may-tour-nav-group';

            const backBtn = document.createElement('button');
            backBtn.type = 'button';
            backBtn.id = 'may-tour-back-btn';
            backBtn.className = 'btn btn-outline btn-xs btn-pill';
            backBtn.textContent = '← Quay lại';
            backBtn.addEventListener('click', () => goToTourStep(controller.tourStepIndex - 1));

            const nextBtn = document.createElement('button');
            nextBtn.type = 'button';
            nextBtn.id = 'may-tour-next-btn';
            nextBtn.className = 'btn btn-primary btn-xs btn-pill';
            nextBtn.textContent = 'Tiếp theo →';
            nextBtn.addEventListener('click', () => {
                const skipPairing = controller.tourType === 'parent' && controller.tourStepIndex === 1 &&
                    document.getElementById('pin-result-box').classList.contains('hidden');
                goToTourStep(controller.tourStepIndex + (skipPairing ? 2 : 1));
            });

            navGroup.appendChild(backBtn);
            navGroup.appendChild(nextBtn);
            controls.appendChild(skipBtn);
            controls.appendChild(navGroup);

            pop.appendChild(head);
            pop.appendChild(title);
            pop.appendChild(desc);
            pop.appendChild(feedback);
            pop.appendChild(controls);

            document.body.appendChild(pop);
            controller.popoverEl = pop;
        }
    }

    function measureSpotlightGeometry(target) {
        const vw = document.documentElement.clientWidth || global.innerWidth || 1280;
        const vh = global.innerHeight || 800;
        const bottomSafeReserve = vw <= 1140 ? 96 : 24;
        const popRect = controller.popoverEl.getBoundingClientRect();
        const popW = popRect.width || Math.min(410, vw - 24);
        const popH = popRect.height || 200;

        if (!target || typeof target.getBoundingClientRect !== 'function') {
            return {
                vw,
                vh,
                hasTarget: false,
                left: 0,
                top: 0,
                width: 0,
                height: 0,
                popLeft: Math.max(12, Math.round((vw - popW) / 2)),
                popTop: 88
            };
        }

        const rect = target.getBoundingClientRect();
        const pad = 8;
        const top = Math.round(rect.top - pad);
        const left = Math.max(8, Math.round(rect.left - pad));
        const width = Math.min(vw - left - 8, Math.max(48, Math.round(rect.width + pad * 2)));
        const height = Math.max(44, Math.round(rect.height + pad * 2));

        let popLeft = vw <= 640 ? 12 : Math.min(vw - popW - 12, Math.max(12, left));
        let popTop = top + height + 14;
        if (popTop + popH > vh - bottomSafeReserve) {
            if (top - popH - 14 >= 68) {
                popTop = top - popH - 14;
            } else {
                popLeft = vw <= 640 ? 12 : Math.max(12, vw - popW - 16);
                popTop = Math.max(70, vh - popH - bottomSafeReserve);
            }
        }
        return {
            vw,
            vh,
            hasTarget: true,
            left,
            top,
            width,
            height,
            popLeft: Math.round(popLeft),
            popTop: Math.round(popTop)
        };
    }

    function applySpotlightGeometry(geom) {
        if (!controller.spotlightEl || !controller.popoverEl || !geom) {
            return;
        }
        controller.currentGeom = geom;
        if (controller.backdropEl && controller.backdropPathEl) {
            controller.backdropEl.setAttribute('viewBox', '0 0 ' + geom.vw + ' ' + geom.vh);
            controller.backdropPathEl.setAttribute(
                'd',
                geom.hasTarget
                    ? buildBackdropCutoutPath(geom.vw, geom.vh, geom.left, geom.top, geom.width, geom.height, 18)
                    : buildBackdropCutoutPath(geom.vw, geom.vh, 0, 0, 0, 0, 0)
            );
            controller.backdropEl.classList.remove('hidden');
        }
        if (geom.hasTarget) {
            controller.spotlightEl.classList.remove('hidden');
            controller.spotlightEl.style.transform = 'translate3d(' + geom.left + 'px,' + geom.top + 'px,0)';
            controller.spotlightEl.style.width = geom.width + 'px';
            controller.spotlightEl.style.height = geom.height + 'px';
        } else {
            controller.spotlightEl.classList.add('hidden');
        }
        controller.popoverEl.style.transform = 'translate3d(' + geom.popLeft + 'px,' + geom.popTop + 'px,0)';
    }

    function lerpGeom(a, b, t) {
        const mix = (x, y) => Math.round((x + (y - x) * t) * 10) / 10;
        return {
            vw: b.vw,
            vh: b.vh,
            hasTarget: b.hasTarget,
            left: mix(a.left, b.left),
            top: mix(a.top, b.top),
            width: mix(a.width, b.width),
            height: mix(a.height, b.height),
            popLeft: mix(a.popLeft, b.popLeft),
            popTop: mix(a.popTop, b.popTop)
        };
    }

    function animateSpotlightTo(targetGeom, durationMs) {
        const startGeom = controller.currentGeom;
        if (!startGeom || !startGeom.hasTarget || !targetGeom.hasTarget || durationMs <= 0 || prefersReducedMotion()) {
            applySpotlightGeometry(targetGeom);
            return;
        }
        const deltaMax = Math.max(
            Math.abs(targetGeom.left - startGeom.left),
            Math.abs(targetGeom.top - startGeom.top),
            Math.abs(targetGeom.width - startGeom.width),
            Math.abs(targetGeom.height - startGeom.height)
        );
        if (deltaMax < 1.5) {
            applySpotlightGeometry(targetGeom);
            return;
        }
        const startTime = (global.performance && typeof global.performance.now === 'function')
            ? global.performance.now()
            : Date.now();
        function frame(nowRaw) {
            if (!controller.tourActive) {
                controller.animRafId = 0;
                return;
            }
            const now = typeof nowRaw === 'number' ? nowRaw : Date.now();
            const rawT = Math.min(1, Math.max(0, (now - startTime) / durationMs));
            const eased = 1 - Math.pow(1 - rawT, 3);
            applySpotlightGeometry(lerpGeom(startGeom, targetGeom, eased));
            if (rawT < 1) {
                controller.animRafId = requestFrame(frame);
            } else {
                controller.animRafId = 0;
            }
        }
        controller.animRafId = requestFrame(frame);
    }

    function trackTargetDuringScroll(target) {
        const started = (global.performance && typeof global.performance.now === 'function')
            ? global.performance.now()
            : Date.now();
        let lastY = global.scrollY || 0;
        let stableFrames = 0;
        function tick(nowRaw) {
            if (!controller.tourActive) {
                controller.scrollRafId = 0;
                return;
            }
            applySpotlightGeometry(measureSpotlightGeometry(target));
            const curY = global.scrollY || 0;
            if (Math.abs(curY - lastY) < 0.5) {
                stableFrames += 1;
            } else {
                stableFrames = 0;
                lastY = curY;
            }
            const now = typeof nowRaw === 'number' ? nowRaw : Date.now();
            if (stableFrames < 4 && (now - started) < 750) {
                controller.scrollRafId = requestFrame(tick);
            } else {
                controller.scrollRafId = 0;
            }
        }
        controller.scrollRafId = requestFrame(tick);
    }

    function scheduleViewportSync() {
        if (!controller.tourActive || controller.viewportRafId) {
            return;
        }
        controller.viewportRafId = requestFrame(() => {
            controller.viewportRafId = 0;
            if (!controller.tourActive) {
                return;
            }
            if (controller.animRafId) {
                if (typeof global.cancelAnimationFrame === 'function') {
                    global.cancelAnimationFrame(controller.animRafId);
                } else {
                    global.clearTimeout(controller.animRafId);
                }
                controller.animRafId = 0;
            }
            const step = controller.tourSteps[controller.tourStepIndex];
            applySpotlightGeometry(measureSpotlightGeometry(step ? step.getTarget() : null));
        });
    }

    function positionSpotlight(options) {
        if (!controller.tourActive || !controller.spotlightEl || !controller.popoverEl) {
            return;
        }
        const step = controller.tourSteps[controller.tourStepIndex];
        if (!step) {
            return;
        }
        const opts = options || {};
        const geom = measureSpotlightGeometry(step.getTarget());
        if (opts.animate && controller.hasPositionedOnce && !prefersReducedMotion()) {
            animateSpotlightTo(geom, 220);
        } else {
            applySpotlightGeometry(geom);
        }
        controller.hasPositionedOnce = true;
    }

    function setTourFeedback(text) {
        if (!controller.popoverEl) {
            return;
        }
        const fb = document.getElementById('may-tour-feedback');
        if (!fb) {
            return;
        }
        if (text) {
            fb.textContent = String(text);
            fb.classList.remove('hidden');
        } else {
            fb.textContent = '';
            fb.classList.add('hidden');
        }
        if (controller.hasPositionedOnce) {
            positionSpotlight({ animate: false });
        }
    }

    function renderTourStep() {
        if (!controller.tourActive) {
            return;
        }
        const step = controller.tourSteps[controller.tourStepIndex];
        if (!step) {
            return;
        }
        global.clearTimeout(controller.advanceTimer);
        step.prepare();
        ensureSpotlightElements();
        controller.popoverEl.classList.remove('hidden');

        document.getElementById('may-tour-step-pill').textContent =
            'Làm cùng Mây · Bước ' + (controller.tourStepIndex + 1) + ' / ' + controller.tourSteps.length;
        document.getElementById('may-tour-title').textContent = step.title;
        document.getElementById('may-tour-desc').textContent = step.desc;
        setTourFeedback('');

        const dotsEl = document.getElementById('may-tour-dots');
        dotsEl.textContent = '';
        controller.tourSteps.forEach((_, idx) => {
            const dot = document.createElement('span');
            dot.className = 'may-tour-dot' +
                (idx === controller.tourStepIndex ? ' is-active' : (idx < controller.tourStepIndex ? ' is-done' : ''));
            dotsEl.appendChild(dot);
        });

        const backBtn = document.getElementById('may-tour-back-btn');
        backBtn.classList.toggle('hidden', controller.tourStepIndex === 0);

        const nextBtn = document.getElementById('may-tour-next-btn');
        nextBtn.classList.toggle('hidden', controller.tourStepIndex === controller.tourSteps.length - 1);
        nextBtn.textContent = step.nextLabel();
        nextBtn.disabled = !step.canManualNext();

        const target = step.getTarget();
        controller.popoverEl.scrollTop = 0;
        // Start at the highlighted action, or the guide for read-only steps.
        const control = target?.matches('button,select,input') ? target :
            target?.querySelector('input:not([type=hidden]),select:not([disabled]),button:not([disabled])');
        (control || controller.popoverEl).focus({ preventScroll: true });

        cancelOverlayAnimations();
        let needsScroll = false;
        if (target && typeof target.getBoundingClientRect === 'function') {
            const reduce = prefersReducedMotion();
            const vh = global.innerHeight || 800;
            const vw = document.documentElement.clientWidth || global.innerWidth || 1280;
            const bottomSafeReserve = vw <= 1140 ? 96 : 24;
            const popH = controller.popoverEl.getBoundingClientRect().height || controller.popoverEl.offsetHeight || 200;
            const rect = target.getBoundingClientRect();
            const minTop = 76;
            const maxBottomWithPop = vh - bottomSafeReserve - popH - 22;
            const alreadyVisible = rect.top >= minTop && (
                rect.bottom <= maxBottomWithPop ||
                (rect.top - popH - 22 >= minTop && rect.bottom <= vh - bottomSafeReserve)
            );
            if (!alreadyVisible) {
                const room = Math.max(0, vh - bottomSafeReserve - popH - 120);
                const offset = 92 + Math.max(0, (room - rect.height) / 2);
                const rawDelta = rect.top - offset;
                const docHeight = document.documentElement.scrollHeight || vh;
                const maxScroll = Math.max(0, docHeight - vh);
                const nextScroll = Math.max(0, Math.min(maxScroll, (global.scrollY || 0) + rawDelta));
                const actualDelta = nextScroll - (global.scrollY || 0);
                if (Math.abs(actualDelta) > 4 && typeof global.scrollBy === 'function') {
                    needsScroll = !reduce;
                    global.scrollBy({ top: actualDelta, behavior: reduce ? 'instant' : 'smooth' });
                }
            }
        }

        if (!controller.hasPositionedOnce) {
            positionSpotlight({ animate: false });
            if (controller.backdropEl) {
                controller.backdropEl.classList.add('is-visible');
            }
            controller.spotlightEl.classList.add('is-visible');
            controller.popoverEl.classList.add('is-visible');
            if (needsScroll && target) {
                trackTargetDuringScroll(target);
            }
        } else if (needsScroll && target) {
            positionSpotlight({ animate: false });
            trackTargetDuringScroll(target);
        } else {
            positionSpotlight({ animate: true });
        }
    }

    function goToTourStep(index) {
        if (!controller.tourActive) {
            return;
        }
        const clamped = Math.max(0, Math.min(controller.tourSteps.length - 1, index));
        controller.tourStepIndex = clamped;
        renderTourStep();
    }

    function clearTourListeners() {
        while (controller.tourCleanups.length) {
            const fn = controller.tourCleanups.pop();
            try {
                fn();
            } catch (_err) {
                // Ignore cleanup error
            }
        }
    }

    function bindTourActionListeners() {
        clearTourListeners();
        const listen = (el, evName, handler, opts) => {
            if (!el || typeof el.addEventListener !== 'function') {
                return;
            }
            el.addEventListener(evName, handler, opts);
            controller.tourCleanups.push(() => el.removeEventListener(evName, handler, opts));
        };

        listen(document, 'keydown', (event) => {
            if (event.key !== 'Tab') return;
            const step = controller.tourSteps[controller.tourStepIndex];
            const target = step.id === 'p4_schedule' ? document.getElementById('schedule-tour-target') : step.getTarget();
            if (!target) return;
            const controls = [target, controller.popoverEl].flatMap(root =>
                [root, ...root.querySelectorAll('input, select, button, a[href], textarea')]
                    .filter(el => el.tabIndex >= 0 && !el.disabled && el.getClientRects().length));
            const index = controls.indexOf(document.activeElement);
            if (!controls.length) return;
            if (index < 0 && document.activeElement !== controller.popoverEl) return;
            event.preventDefault();
            const next = index < 0 ? (event.shiftKey ? controls.length - 1 : 0)
                : (index + (event.shiftKey ? -1 : 1) + controls.length) % controls.length;
            controls[next].focus();
        });
        listen(global, 'resize', scheduleViewportSync);
        listen(global, 'scroll', scheduleViewportSync, { capture: true, passive: true });

        if (controller.tourType === 'parent') {
            const addBtn = document.getElementById('toggle-add-child-btn');
            for (const button of [addBtn, document.getElementById('cancel-add-child-btn')]) {
                listen(button, 'click', () => {
                    if (controller.tourStepIndex === 0) renderTourStep();
                });
            }
            const childSel = document.getElementById('child-select');
            listen(childSel, 'change', () => {
                if (controller.tourActive && controller.tourStepIndex === 0 && childSel.value) {
                    setTourFeedback('Đã chọn hồ sơ! Chuyển sang bước tạo mã PIN kết nối máy...');
                    global.clearTimeout(controller.advanceTimer);
                    controller.advanceTimer = global.setTimeout(() => goToTourStep(1), 350);
                }
            });
            listen(global, 'ogk:child-created', () => {
                if (controller.tourActive && controller.tourStepIndex === 0) {
                    setMascotMood('happy');
                    setTourFeedback('Đã tạo hồ sơ bé thành công! Chuyển sang bước ghép nối máy tính...');
                    global.clearTimeout(controller.advanceTimer);
                    controller.advanceTimer = global.setTimeout(() => goToTourStep(1), 450);
                }
            });
            listen(global, 'ogk:pin-generated', () => {
                if (controller.tourActive && controller.tourStepIndex === 1) {
                    setMascotMood('radar');
                    goToTourStep(2);
                    setTourFeedback('Đã sinh mã PIN 10 phút! Hãy sao chép mã để nhập vào máy con.');
                }
            });
            listen(global, 'ogk:pin-copied', () => {
                if (controller.tourActive && controller.tourStepIndex === 2) {
                    setMascotMood('radar');
                    setTourFeedback('Đã sao chép mã PIN! Mây đang lắng nghe kết nối từ máy con (hoặc bấm "Tiếp tục chọn lịch").');
                }
            });
            listen(global, 'ogk:device-paired', () => {
                if (controller.tourStepIndex === 2) {
                    setMascotMood('happy');
                    setTourFeedback('Đã ghép máy của con! Bạn có thể tiếp tục chọn lịch.');
                }
            });
            listen(global, 'ogk:ws-connected', () => {
                if (controller.tourActive && controller.tourStepIndex === 2) {
                    setMascotMood('happy');
                    setTourFeedback('Tuyệt vời! Thiết bị của bé đã kết nối trực tuyến thành công!');
                }
            });
            listen(global, 'ogk:preset-previewed', (ev) => {
                if (controller.tourActive && controller.tourStepIndex === 3) {
                    const label = ev && ev.detail && ev.detail.label ? ev.detail.label : 'kịch bản mẫu';
                    const summary = ev.detail?.summary;
                    if (summary) setTourFeedback(label + ' · Mở thêm ' + summary.addedHours +
                        ' giờ, khóa lại ' + summary.removedHours + ' giờ mỗi tuần.');
                }
            });
            listen(global, 'ogk:schedule-edited', (ev) => {
                if (controller.tourActive && controller.tourStepIndex === 3) {
                    const autoAdvance = Boolean(ev && ev.detail && ev.detail.commitStep);
                    setTourFeedback('Đã ghi nhận thay đổi lịch tuần! Bước cuối: bấm "Lưu thay đổi".');
                    if (autoAdvance && controller.ctx.hasUnsavedChanges) {
                        global.clearTimeout(controller.advanceTimer);
                        controller.advanceTimer = global.setTimeout(() => goToTourStep(4), 380);
                    }
                }
            });
            listen(global, 'ogk:policy-saved', () => {
                if (controller.tourStepIndex >= 3) {
                    setMascotMood('happy');
                    completeTour('Hoàn tất 5 bước cùng Bạn Mây! Chính sách đã được ký & lưu an toàn.');
                }
            });
        } else if (controller.tourType === 'child') {
            ['cv-tab-more-time', 'cv-tab-unblock'].forEach((id) => {
                listen(document.getElementById(id), 'click', () => {
                    if (controller.tourActive && controller.tourStepIndex === 2) {
                        setTourFeedback('Đã chọn loại lời nhắn! Hãy xem các mức phút hoặc chuyển sang viết lời nhắn.');
                        positionSpotlight();
                    }
                });
            });
            document.querySelectorAll('.minute-chip').forEach((chip) => {
                listen(chip, 'click', () => {
                    if (controller.tourActive && controller.tourStepIndex === 2) {
                        setTourFeedback('Đã chọn thời gian xin thêm! Chuyển sang bước viết lời nhắn cho ba mẹ...');
                        global.clearTimeout(controller.advanceTimer);
                        controller.advanceTimer = global.setTimeout(() => goToTourStep(3), 320);
                    }
                });
            });
            document.querySelectorAll('.reason-chip').forEach((chip) => {
                listen(chip, 'click', () => {
                    if (controller.tourActive && controller.tourStepIndex === 3) {
                        setTourFeedback('Lời nhắn rất lễ phép! Giờ em bấm "Gửi lời nhắn cho ba mẹ" nhé.');
                    }
                });
            });
            listen(global, 'ogk:child-request-sent', () => {
                if (controller.tourStepIndex === 3) {
                    setMascotMood('sent');
                    completeTour('Tuyệt lắm! Lời nhắn của em đã gửi tới ba mẹ — hoàn tất 4 bước cùng Mây!');
                }
            });
        }
    }

    function startTour(forcedType, triggerEl) {
        if (typeof document === 'undefined') {
            return false;
        }
        closeOndemandMenu(false);
        const persona = forcedType || resolvePersona(controller.ctx);

        if (controller.tourActive) return false;
        if (persona === 'parent' && controller.ctx.page !== 'dashboard') {
            const savedChild = window.OGKCommon && window.OGKCommon.getSavedChildId
                ? window.OGKCommon.getSavedChildId()
                : null;
            const qs = savedChild ? '?may_tour=1&child_id=' + encodeURIComponent(savedChild) : '?may_tour=1';
            global.location.href = '/dashboard' + qs;
            return true;
        }
        if (persona === 'child' && controller.ctx.page !== 'child_view') {
            global.location.href = '/dashboard/child-view?may_tour=1';
            return true;
        }

        controller.tourReturnFocusEl = triggerEl || document.activeElement || null;
        controller.tourType = persona === 'child' ? 'child' : 'parent';
        controller.tourSteps = controller.tourType === 'child' ? buildChildTourSteps() : buildParentTourSteps();
        controller.tourStepIndex = 0;
        controller.hasPositionedOnce = false;
        controller.currentGeom = null;
        controller.tourActive = true;
        if (document.body && document.body.dataset) {
            document.body.dataset.mayTourActive = '1';
        }
        bindTourActionListeners();
        renderAssistantDom();
        renderTourStep();
        return true;
    }

    function stopTour(options) {
        const opts = options || {};
        global.clearTimeout(controller.advanceTimer);
        cancelOverlayAnimations();
        clearTourListeners();
        controller.tourActive = false;
        controller.hasPositionedOnce = false;
        controller.currentGeom = null;
        if (typeof document !== 'undefined' && document.body && document.body.dataset) {
            delete document.body.dataset.mayTourActive;
        }
        if (controller.backdropEl) {
            controller.backdropEl.classList.remove('is-visible');
            controller.backdropEl.classList.add('hidden');
        }
        if (controller.spotlightEl) {
            controller.spotlightEl.classList.remove('is-visible');
            controller.spotlightEl.classList.add('hidden');
        }
        if (controller.popoverEl) {
            controller.popoverEl.classList.remove('is-visible');
            controller.popoverEl.classList.add('hidden');
        }
        if (opts.skipped && controller.tourType === 'parent' && controller.parentCollapsed == null) {
            controller.parentCollapsed = '1';
        }
        renderAssistantDom();
        if (controller.tourReturnFocusEl && typeof controller.tourReturnFocusEl.focus === 'function') {
            try {
                controller.tourReturnFocusEl.focus({ preventScroll: true });
            } catch (_err) {
                // Ignore focus error
            }
        }
        controller.tourReturnFocusEl = null;
        if (document.activeElement === document.body) document.getElementById('may-compact-pill')?.focus({ preventScroll: true });
    }

    function completeTour(toastMessage) {
        if (!controller.tourActive) return;
        const key = controller.tourType === 'child' ? STORAGE_KEYS.CHILD_TOUR_DONE : STORAGE_KEYS.PARENT_TOUR_DONE;
        writeStorage(key, '1');
        stopTour({ skipped: false });
        setMascotMood(controller.tourType === 'child' ? 'sent' : 'happy');
        if (toastMessage && global.OGKCommon && typeof global.OGKCommon.showToast === 'function') {
            global.OGKCommon.showToast(toastMessage, 'success');
        }
    }

    function setParentCollapsed(collapsed) {
        closeOndemandMenu(false);
        controller.parentCollapsed = collapsed ? '1' : '0';
        writeStorage(STORAGE_KEYS.PARENT_COLLAPSED, controller.parentCollapsed);
        renderAssistantDom();
        document.getElementById(collapsed ? 'may-compact-pill' : 'may-collapse-btn')?.focus();
    }

    function bindHostControls() {
        if (typeof document === 'undefined' || typeof document.getElementById !== 'function') {
            return;
        }
        const bindOnce = (id, handler) => {
            const el = document.getElementById(id);
            if (!el || (el.dataset && el.dataset.mayBound === '1')) {
                return;
            }
            if (el.dataset) {
                el.dataset.mayBound = '1';
            }
            el.addEventListener('click', handler);
        };

        bindOnce('may-tour-start-btn', (ev) => startTour(null, ev.currentTarget));
        bindOnce('may-child-tour-btn', (ev) => startTour('child', ev.currentTarget));
        bindOnce('may-collapse-btn', () => setParentCollapsed(true));
        bindOnce('may-menu-expand', () => setParentCollapsed(false));
        bindOnce('may-compact-pill', () => {
            const menu = document.getElementById('may-ondemand-menu');
            const pill = document.getElementById('may-compact-pill');
            if (!menu || !pill) {
                return;
            }
            const nextOpen = menu.classList.contains('hidden');
            menu.classList.toggle('hidden', !nextOpen);
            pill.setAttribute('aria-expanded', String(nextOpen));
        });
        bindOnce('may-menu-run-tour', () => {
            const pill = document.getElementById('may-compact-pill');
            startTour(null, pill);
        });
        if (!controller.boundGlobal && typeof document.addEventListener === 'function') {
            controller.boundGlobal = true;
            const syncPreference = () => {
                controller.parentCollapsed = readStorage(STORAGE_KEYS.PARENT_COLLAPSED);
                renderAssistantDom();
            };
            global.addEventListener?.('pageshow', event => {
                if (event.persisted) syncPreference();
            });
            global.addEventListener?.('storage', event => {
                if (event.key === STORAGE_KEYS.PARENT_COLLAPSED) syncPreference();
            });
            document.addEventListener('click', (ev) => {
                const anchor = document.querySelector('.may-compact-anchor');
                if (anchor && !anchor.contains(ev.target)) {
                    closeOndemandMenu(false);
                }
            });
            document.addEventListener('keydown', (ev) => {
                if (ev.key !== 'Escape') {
                    return;
                }
                if (controller.tourActive) {
                    ev.preventDefault();
                    stopTour({ skipped: true });
                    return;
                }
                const menu = document.getElementById('may-ondemand-menu');
                if (menu && !menu.classList.contains('hidden')) {
                    ev.preventDefault();
                    closeOndemandMenu(true);
                }
            });
        }
    }

    function checkAutoStartTourParam() {
        if (!global.location || !global.location.search) {
            return;
        }
        const params = new URLSearchParams(global.location.search);
        if (params.get('may_tour') === '1') {
            params.delete('may_tour');
            const cleanQs = params.toString();
            const nextUrl = global.location.pathname + (cleanQs ? '?' + cleanQs : '') + (global.location.hash || '');
            if (global.history && typeof global.history.replaceState === 'function') {
                global.history.replaceState(global.history.state, '', nextUrl);
            }
            startTour(null, document.getElementById('may-tour-start-btn') || document.getElementById('may-child-tour-btn'));
        }
    }

    function init(initialContext) {
        Object.assign(controller.ctx, initialContext || {});
        bindHostControls();
        renderAssistantDom();
        if (controller.ctx.checkTourParam) {
            checkAutoStartTourParam();
        }
    }

    function updateContext(patch) {
        Object.assign(controller.ctx, patch || {});
        bindHostControls();
        renderAssistantDom();
        if (controller.tourActive) {
            const step = controller.tourSteps[controller.tourStepIndex];
            const nextBtn = typeof document !== 'undefined' && typeof document.getElementById === 'function'
                ? document.getElementById('may-tour-next-btn')
                : null;
            if (step && nextBtn) {
                nextBtn.textContent = step.nextLabel();
                nextBtn.disabled = !step.canManualNext();
            }
            positionSpotlight();
        }
        if (patch && patch.checkTourParam) {
            checkAutoStartTourParam();
        }
    }

    function isTourActive() {
        return Boolean(controller.tourActive);
    }

    const OGKMay = {
        STORAGE_KEYS,
        resolvePersona,
        computeFamiliarity,
        evaluatePersonaAndState,
        setMascotMood,
        init,
        updateContext,
        startTour,
        stopTour,
        completeTour,
        isTourActive
    };

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = { OGKMay };
    }
    global.OGKMay = OGKMay;
})(typeof window !== 'undefined' ? window : globalThis);
