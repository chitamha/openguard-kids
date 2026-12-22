/**
 * OpenGuard Kids — Biểu đồ Thống kê & Phân tích (ActivityWatch + StayFree + Offline Fallback).
 * Bảo mật: Không sử dụng innerHTML với dữ liệu động để chống XSS.
 */
(function initOpenGuardCharts(global) {
    'use strict';

    const PALETTE = {
        primary: '#6D4AFF',
        primarySoft: 'rgba(109, 74, 255, 0.18)',
        secondary: '#3B82F6',
        secondarySoft: 'rgba(59, 130, 246, 0.16)',
        education: '#14B8A6',
        entertainment: '#F59E0B',
        social: '#EC4899',
        games: '#8B5CF6',
        harmful: '#EF4444',
        harmfulSoft: 'rgba(239, 68, 68, 0.72)',
        uncategorized: '#94A3B8',
        activeGreen: '#4ADE80',
        slate: '#475569',
        grid: 'rgba(148, 163, 184, 0.22)'
    };

    const CATEGORY_CHART_SERIES = [
        { key: 'education', label: 'Giáo dục', color: PALETTE.education },
        { key: 'kids_entertainment', label: 'Giải trí', color: PALETTE.entertainment },
        { key: 'social_media', label: 'Mạng xã hội', color: PALETTE.social },
        { key: 'online_games', label: 'Trò chơi', color: PALETTE.games },
        { key: 'harmful_content', label: 'Không phù hợp', color: PALETTE.harmful },
        { key: 'uncategorized', label: 'Chưa phân loại', color: PALETTE.uncategorized }
    ];

    const instances = new Map();

    if (global.Chart?.defaults?.font && global.document?.body) {
        global.Chart.defaults.font.family = global.getComputedStyle(document.body).fontFamily;
        document.fonts?.ready.then(() => {
            instances.forEach(chart => chart.update('none'));
        });
    }

    function hasChartJs() {
        return typeof global.Chart === 'function';
    }

    function destroyChart(key) {
        const existing = instances.get(key);
        if (existing && typeof existing.destroy === 'function') {
            existing.destroy();
        }
        instances.delete(key);
    }

    function shortDateLabel(isoDate) {
        const parts = String(isoDate || '').split('-');
        if (parts.length === 3) {
            return parts[2] + '/' + parts[1];
        }
        return String(isoDate || '');
    }

    function clearFallback(canvas) {
        if (!canvas || !canvas.parentElement) {
            return;
        }
        const prev = canvas.parentElement.querySelector('.chart-fallback');
        if (prev) {
            prev.remove();
        }
        canvas.classList.remove('hidden');
    }

    function renderFallbackBars(canvas, rows, emptyText, unitLabel, colorHex) {
        if (!canvas || !canvas.parentElement) {
            return;
        }
        clearFallback(canvas);
        canvas.classList.add('hidden');

        const box = document.createElement('div');
        box.className = 'chart-fallback';

        if (!rows || rows.length === 0) {
            const p = document.createElement('p');
            p.className = 'chart-empty muted';
            p.textContent = emptyText || 'Chưa có dữ liệu trong khoảng thời gian này.';
            box.appendChild(p);
            canvas.parentElement.appendChild(box);
            return;
        }

        const maxVal = Math.max(
            1,
            ...rows.map((item) => Math.max(0, Number(item.value) || 0))
        );

        rows.forEach((item) => {
            const rowEl = document.createElement('div');
            rowEl.className = 'fb-bar-row';

            const labelEl = document.createElement('span');
            labelEl.className = 'fb-bar-label';
            labelEl.textContent = String(item.label);
            labelEl.title = String(item.label);

            const trackEl = document.createElement('div');
            trackEl.className = 'fb-bar-track';

            const fillEl = document.createElement('div');
            fillEl.className = 'fb-bar-fill';
            const val = Math.max(0, Number(item.value) || 0);
            fillEl.style.width = ((val / maxVal) * 100).toFixed(1) + '%';
            fillEl.style.backgroundColor = item.color || colorHex || PALETTE.primary;
            trackEl.appendChild(fillEl);

            const valEl = document.createElement('span');
            valEl.className = 'fb-bar-value';
            valEl.textContent = val.toFixed(val % 1 === 0 ? 0 : 1) + ' ' + (unitLabel || '');

            rowEl.appendChild(labelEl);
            rowEl.appendChild(trackEl);
            rowEl.appendChild(valEl);
            box.appendChild(rowEl);
        });

        canvas.parentElement.appendChild(box);
    }

    function commonTooltip() {
        return {
            backgroundColor: '#0F172A',
            titleColor: '#F8FAFC',
            bodyColor: '#E2E8F0',
            padding: 10,
            cornerRadius: 10,
            displayColors: true,
            boxPadding: 4
        };
    }

    function makeLinearGradient(ctx, topColor, bottomColor) {
        const grad = ctx.createLinearGradient(0, 0, 0, 220);
        grad.addColorStop(0, topColor);
        grad.addColorStop(1, bottomColor);
        return grad;
    }

    /**
     * StayFree smooth spline comparison chart (Ứng dụng vs Website) for 7/30 days.
     */
    function renderTrendComparisonChart(canvas, points) {
        if (!canvas) {
            return null;
        }
        destroyChart('overviewTrend');
        const list = Array.isArray(points) ? points : [];
        const hasValues = list.some((p) => (Number(p.appMinutes) || 0) > 0 || (Number(p.webMinutes) || 0) > 0);

        if (!hasChartJs() || !hasValues) {
            renderFallbackBars(
                canvas,
                hasValues
                    ? list.map((p) => ({
                        label: p.label || shortDateLabel(p.date),
                        value: (Number(p.appMinutes) || 0) + (Number(p.webMinutes) || 0),
                        color: PALETTE.primary
                    }))
                    : [],
                'Chưa ghi nhận thời lượng Ứng dụng / Website trong khoảng này.',
                'phút',
                PALETTE.primary
            );
            return null;
        }

        clearFallback(canvas);
        const ctx = canvas.getContext('2d');
        const appGrad = makeLinearGradient(ctx, 'rgba(109, 74, 255, 0.24)', 'rgba(109, 74, 255, 0.01)');
        const webGrad = makeLinearGradient(ctx, 'rgba(59, 130, 246, 0.18)', 'rgba(59, 130, 246, 0.01)');

        const chart = new global.Chart(ctx, {
            type: 'line',
            data: {
                labels: list.map((p) => p.label || shortDateLabel(p.date)),
                datasets: [
                    {
                        label: 'Ứng dụng',
                        data: list.map((p) => Number(p.appMinutes) || 0),
                        borderColor: PALETTE.primary,
                        backgroundColor: appGrad,
                        borderWidth: 2.5,
                        tension: 0.4,
                        fill: true,
                        pointRadius: 3.5,
                        pointHoverRadius: 5,
                        pointBackgroundColor: PALETTE.primary,
                        pointBorderColor: '#FFFFFF',
                        pointBorderWidth: 1.5
                    },
                    {
                        label: 'Website',
                        data: list.map((p) => Number(p.webMinutes) || 0),
                        borderColor: PALETTE.secondary,
                        backgroundColor: webGrad,
                        borderWidth: 2.2,
                        tension: 0.4,
                        fill: true,
                        pointRadius: 3.5,
                        pointHoverRadius: 5,
                        pointBackgroundColor: PALETTE.secondary,
                        pointBorderColor: '#FFFFFF',
                        pointBorderWidth: 1.5
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: { mode: 'index', intersect: false },
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { boxWidth: 10, usePointStyle: true, padding: 14 }
                    },
                    tooltip: commonTooltip()
                },
                scales: {
                    x: { grid: { display: false } },
                    y: {
                        beginAtZero: true,
                        grid: { color: PALETTE.grid },
                        ticks: { callback: (v) => v + 'p' }
                    }
                }
            }
        });
        instances.set('overviewTrend', chart);
        return chart;
    }

    /**
     * StayFree hourly area chart (1 ngày: 8:00 - 22:00) with blue dots and soft tint.
     */
    function renderHourlyAreaChart(canvas, hourlyPoints) {
        if (!canvas) {
            return null;
        }
        destroyChart('overviewTrend');
        const list = Array.isArray(hourlyPoints) ? hourlyPoints : [];
        const hasValues = list.some((p) => (Number(p.minutes) || 0) > 0);

        if (!hasChartJs() || !hasValues) {
            renderFallbackBars(
                canvas,
                hasValues
                    ? list.filter((p) => p.minutes > 0).map((p) => ({
                        label: p.label,
                        value: p.minutes,
                        color: PALETTE.secondary
                    }))
                    : [],
                'Chưa có hoạt động theo giờ trong ngày này.',
                'phút',
                PALETTE.secondary
            );
            return null;
        }

        clearFallback(canvas);
        const ctx = canvas.getContext('2d');
        const blueGrad = makeLinearGradient(ctx, 'rgba(59, 130, 246, 0.22)', 'rgba(59, 130, 246, 0.02)');

        const chart = new global.Chart(ctx, {
            type: 'line',
            data: {
                labels: list.map((p) => p.label),
                datasets: [
                    {
                        label: 'Thời lượng theo giờ (phút)',
                        data: list.map((p) => Number(p.minutes) || 0),
                        borderColor: PALETTE.secondary,
                        backgroundColor: blueGrad,
                        borderWidth: 2.5,
                        tension: 0.35,
                        fill: true,
                        pointRadius: 4,
                        pointHoverRadius: 6,
                        pointBackgroundColor: PALETTE.secondary,
                        pointBorderColor: '#FFFFFF',
                        pointBorderWidth: 1.5
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false },
                    tooltip: commonTooltip()
                },
                scales: {
                    x: { grid: { color: 'rgba(148, 163, 184, 0.14)' } },
                    y: {
                        beginAtZero: true,
                        suggestedMax: 60,
                        grid: { color: PALETTE.grid },
                        ticks: { callback: (v) => v + 'p' }
                    }
                }
            }
        });
        instances.set('overviewTrend', chart);
        return chart;
    }

    /**
     * ActivityWatch stacked hourly bar chart (0-60p) colored by 6 content categories.
     */
    function renderHourlyStackedChart(canvas, hourlyMatrix) {
        if (!canvas) {
            return null;
        }
        destroyChart('hourlyStacked');
        const rows = Array.isArray(hourlyMatrix) ? hourlyMatrix : [];
        const hasValues = rows.some((r) =>
            CATEGORY_CHART_SERIES.some((cat) => (Number(r[cat.key]) || 0) > 0)
        );

        if (!hasChartJs() || !hasValues) {
            renderFallbackBars(
                canvas,
                [],
                'Chưa có phân bổ theo giờ cho 6 nhóm nội dung.',
                'phút',
                PALETTE.education
            );
            return null;
        }

        clearFallback(canvas);
        const datasets = CATEGORY_CHART_SERIES.map((cat) => ({
            label: cat.label,
            data: rows.map((r) => Math.round((Number(r[cat.key]) || 0) * 10) / 10),
            backgroundColor: cat.color,
            borderRadius: 3,
            maxBarThickness: 18
        }));

        const chart = new global.Chart(canvas.getContext('2d'), {
            type: 'bar',
            data: {
                labels: rows.map((r) => r.label),
                datasets
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: { mode: 'index', intersect: false },
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { boxWidth: 10, usePointStyle: true, padding: 10, font: { size: 11 } }
                    },
                    tooltip: commonTooltip()
                },
                scales: {
                    x: { stacked: true, grid: { display: false } },
                    y: {
                        stacked: true,
                        beginAtZero: true,
                        suggestedMax: 60,
                        grid: { color: PALETTE.grid },
                        ticks: { callback: (v) => v + 'p' }
                    }
                }
            }
        });
        instances.set('hourlyStacked', chart);
        return chart;
    }

    /**
     * ActivityWatch 6-Category Sunburst / Concentric Donut chart.
     */
    function renderCategorySunburstChart(canvas, categoryMinutesMap) {
        if (!canvas) {
            return null;
        }
        destroyChart('categorySunburst');
        const map = categoryMinutesMap || {};
        const outerEntries = CATEGORY_CHART_SERIES
            .map((cat) => ({
                key: cat.key,
                label: cat.label,
                color: cat.color,
                value: Math.max(0, Number(map[cat.key]) || 0)
            }))
            .filter((item) => item.value > 0);

        const total = outerEntries.reduce((acc, item) => acc + item.value, 0);

        if (!hasChartJs() || total <= 0) {
            renderFallbackBars(
                canvas,
                outerEntries.map((it) => ({ label: it.label, value: it.value, color: it.color })),
                'Chưa có thời lượng theo 6 nhóm để hiển thị vòng phân bổ.',
                'phút',
                PALETTE.primary
            );
            return null;
        }

        clearFallback(canvas);
        const safeFocus = (Number(map.education) || 0) + (Number(map.kids_entertainment) || 0);
        const socialGames = (Number(map.social_media) || 0) + (Number(map.online_games) || 0);
        const otherRisk = (Number(map.harmful_content) || 0) + (Number(map.uncategorized) || 0);

        const innerLabels = ['Học & Giải trí', 'Mạng XH & Game', 'Khác / Bị chặn'];
        const innerData = [safeFocus, socialGames, otherRisk];
        const innerColors = ['#0D9488', '#7C3AED', '#64748B'];

        const chart = new global.Chart(canvas.getContext('2d'), {
            type: 'doughnut',
            data: {
                labels: outerEntries.map((e) => e.label),
                datasets: [
                    {
                        label: '6 nhóm nội dung',
                        data: outerEntries.map((e) => Math.round(e.value * 10) / 10),
                        backgroundColor: outerEntries.map((e) => e.color),
                        borderWidth: 2,
                        borderColor: '#FFFFFF'
                    },
                    {
                        label: 'Tổng quan nhóm',
                        data: innerData,
                        backgroundColor: innerColors,
                        borderWidth: 2,
                        borderColor: '#FFFFFF'
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '42%',
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { boxWidth: 10, usePointStyle: true, padding: 10, font: { size: 11 } }
                    },
                    tooltip: {
                        ...commonTooltip(),
                        callbacks: {
                            label: (ctx) => {
                                const val = Number(ctx.raw) || 0;
                                const label = ctx.datasetIndex === 1
                                    ? innerLabels[ctx.dataIndex]
                                    : ctx.label;
                                const pct = total > 0 ? Math.round((val / total) * 100) : 0;
                                return `${label}: ${val.toFixed(1)} phút (${pct}%)`;
                            }
                        }
                    }
                }
            }
        });
        instances.set('categorySunburst', chart);
        return chart;
    }

    /**
     * Existing Reports Page charts (Preserved API + Updated Design Tokens).
     */
    // Both daily plots use the same date positions but independent units.
    function renderDailyBars(key, canvas, points, values, label, unit, color, limits) {
        if (!canvas) return null;
        destroyChart(key);
        const labels = points.map(p => shortDateLabel(p.date));
        if (!hasChartJs() || !points.length) {
            renderFallbackBars(canvas, labels.map((date, i) => ({
                label: limits && Number.isFinite(limits[i]) ? date + ' (hạn ' + limits[i] + 'p)' : date,
                value: values[i]
            })), 'Chưa có dữ liệu trong khoảng này.', unit, color);
            return null;
        }

        clearFallback(canvas);
        const datasets = [{
            type: 'bar', order: 1, label, data: values, backgroundColor: color,
            borderRadius: 5, maxBarThickness: 34
        }];
        if (limits?.some(Number.isFinite)) {
            datasets.push({
                type: 'line', order: 0, label: 'Hạn mức hiện tại', data: limits,
                stepped: 'middle', borderColor: PALETTE.entertainment,
                borderDash: [5, 4], borderWidth: 2, pointRadius: 0,
                backgroundColor: PALETTE.entertainment, fill: false
            });
        }

        const chart = new global.Chart(canvas.getContext('2d'), {
            type: 'bar',
            data: { labels, datasets },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                layout: { padding: { top: 10, right: 8 } },
                interaction: { mode: 'index', intersect: false },
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        ...commonTooltip(),
                        itemSort: (a, b) => a.datasetIndex - b.datasetIndex,
                        callbacks: {
                            label: ctx => ctx.dataset.label + ': ' + ctx.parsed.y.toLocaleString('vi-VN') + ' ' + unit
                        }
                    }
                },
                scales: {
                    x: {
                        grid: { display: false },
                        ticks: { maxRotation: 0, autoSkipPadding: 8 }
                    },
                    y: {
                        beginAtZero: true,
                        grace: '10%',
                        ticks: { precision: 0, maxTicksLimit: 4, format: { notation: 'compact' } },
                        afterFit: axis => { axis.width = 44; },
                        grid: { color: PALETTE.grid },
                        border: { display: false }
                    }
                }
            },
            plugins: [{
                id: 'dailyValues',
                afterDatasetsDraw(chart) {
                    const { ctx, chartArea } = chart;
                    const slot = chartArea.width / labels.length;
                    ctx.save();
                    // Chart.js stops at the category centres. Cover the two outer
                    // half-days too, including the single-day report.
                    const points = datasets.length > 1 ? chart.getDatasetMeta(1).data : null;
                    if (points) {
                        const first = points[0];
                        const last = points[points.length - 1];
                        ctx.strokeStyle = datasets[1].borderColor;
                        ctx.lineWidth = datasets[1].borderWidth;
                        ctx.setLineDash(datasets[1].borderDash);
                        ctx.beginPath();
                        if (!first.skip) {
                            ctx.moveTo(chartArea.left, first.y);
                            ctx.lineTo(first.x, first.y);
                        }
                        if (!last.skip) {
                            ctx.moveTo(last.x, last.y);
                            ctx.lineTo(chartArea.right, last.y);
                        }
                        ctx.stroke();
                    }
                    ctx.font = '600 12px ' + global.Chart.defaults.font.family;
                    ctx.textAlign = 'center';
                    ctx.fillStyle = PALETTE.slate;
                    chart.getDatasetMeta(0).data.forEach((bar, i) => {
                        if (!values[i]) return;
                        const text = values[i].toLocaleString('vi-VN', { maximumFractionDigits: 2 });
                        if (ctx.measureText(text).width + 6 > slot) return;
                        const limitY = points ? points[i].y : Infinity;
                        const y = limitY < bar.y && bar.y - limitY < 20 ? limitY : bar.y;
                        ctx.fillText(text, bar.x, y - 5);
                    });
                    ctx.restore();
                }
            }]
        });
        instances.set(key, chart);
        return chart;
    }

    function renderDailyUsageChart(canvas, dailyUsage, dailyLimitMinutes, weekendLimitMinutes, blocksCanvas) {
        const points = Array.isArray(dailyUsage) ? dailyUsage : [];
        // Dates are already grouped by policy day. Avoid converting them to browser time.
        const limits = points.map(({ date }) => {
            const day = new Date(date + 'T00:00:00Z').getUTCDay();
            const weekend = day === 0 || day === 6;
            const value = weekend ? weekendLimitMinutes ?? dailyLimitMinutes : dailyLimitMinutes;
            return value == null ? null : Math.max(0, Number(value));
        });

        renderDailyBars('dailyBlocks', blocksCanvas, points, points.map(p => Number(p.blocked_count) || 0),
            'Bị chặn', 'lượt', PALETTE.harmful);
        return renderDailyBars('daily', canvas, points, points.map(p => Number(p.active_minutes) || 0),
            'Đã dùng', 'phút', PALETTE.primary, limits);
    }

    function renderHorizontalBarChart(key, canvas, items, opts) {
        if (!canvas) {
            return null;
        }
        destroyChart(key);
        const list = Array.isArray(items) ? items.slice(0, 10) : [];
        const valueGetter = opts.valueGetter;
        const unitLabel = opts.unitLabel || '';

        if (!hasChartJs() || list.length === 0) {
            renderFallbackBars(
                canvas,
                list.map((item) => ({
                    label: opts.labelGetter ? opts.labelGetter(item) : item.subject,
                    value: valueGetter(item),
                    color: opts.color
                })),
                opts.emptyText,
                unitLabel,
                opts.color
            );
            return null;
        }

        clearFallback(canvas);
        const chart = new global.Chart(canvas.getContext('2d'), {
            type: 'bar',
            data: {
                labels: list.map((item) => (opts.labelGetter ? opts.labelGetter(item) : item.subject)),
                datasets: [
                    {
                        label: opts.datasetLabel,
                        data: list.map(valueGetter),
                        backgroundColor: opts.color,
                        borderRadius: 6,
                        maxBarThickness: 22
                    }
                ]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false },
                    tooltip: commonTooltip()
                },
                scales: {
                    x: {
                        beginAtZero: true,
                        ticks: opts.integerAxis ? { precision: 0 } : {},
                        grid: { color: PALETTE.grid },
                        title: { display: Boolean(unitLabel), text: unitLabel }
                    },
                    y: {
                        grid: { display: false }
                    }
                }
            }
        });
        instances.set(key, chart);
        return chart;
    }

    function renderTopAppsChart(canvas, topApps) {
        return renderHorizontalBarChart('topApps', canvas, topApps, {
            datasetLabel: 'Thời lượng (phút)',
            unitLabel: 'phút',
            color: PALETTE.primary,
            emptyText: 'Chưa ghi nhận dữ liệu ứng dụng (NT2).',
            valueGetter: (item) => Number(item.total_minutes) || 0
        });
    }

    function renderTopDomainsChart(canvas, topDomains) {
        const rawList = Array.isArray(topDomains) ? topDomains : [];
        const toSld = global.OGKCommon && global.OGKCommon.toSecondLevelDomain
            ? global.OGKCommon.toSecondLevelDomain
            : (s) => s;
        const mergedMap = new Map();
        rawList.forEach((item) => {
            const label = toSld(item.subject) || String(item.subject || '');
            if (!label) {
                return;
            }
            const existing = mergedMap.get(label);
            if (existing) {
                existing.total_seconds += Number(item.total_seconds) || 0;
                existing.total_minutes = Math.round(
                    ((Number(existing.total_minutes) || 0) + (Number(item.total_minutes) || 0)) * 100
                ) / 100;
                existing.event_count += Number(item.event_count) || 0;
                existing.blocked_count += Number(item.blocked_count) || 0;
            } else {
                mergedMap.set(label, {
                    subject: label,
                    total_seconds: Number(item.total_seconds) || 0,
                    total_minutes: Number(item.total_minutes) || 0,
                    event_count: Number(item.event_count) || 0,
                    blocked_count: Number(item.blocked_count) || 0
                });
            }
        });
        const list = Array.from(mergedMap.values()).sort((a, b) => (
            (b.total_minutes - a.total_minutes)
            || (b.event_count - a.event_count)
            || a.subject.localeCompare(b.subject)
        ));
        const hasMinutes = list.some((i) => (Number(i.total_minutes) || 0) > 0);
        return renderHorizontalBarChart('topDomains', canvas, list, {
            datasetLabel: hasMinutes ? 'Thời lượng (phút)' : 'Số sự kiện',
            unitLabel: hasMinutes ? 'phút' : 'lượt',
            color: PALETTE.secondary,
            integerAxis: !hasMinutes,
            emptyText: 'Chưa ghi nhận dữ liệu tên miền cấp hai (NT2).',
            labelGetter: (item) => item.subject,
            valueGetter: (item) => (
                hasMinutes
                    ? Number(item.total_minutes) || 0
                    : Number(item.event_count) || 0
            )
        });
    }

    function renderBlockedBreakdownChart(canvas, webBlocked, appBlocked) {
        if (!canvas) {
            return null;
        }
        destroyChart('blockedBreakdown');
        const webVal = Math.max(0, Number(webBlocked) || 0);
        const appVal = Math.max(0, Number(appBlocked) || 0);
        const total = webVal + appVal;

        if (!hasChartJs() || total === 0) {
            renderFallbackBars(
                canvas,
                total > 0
                    ? [
                        { label: 'Chặn Web (DNS Sinkhole)', value: webVal, color: PALETTE.harmful },
                        { label: 'Chặn Ứng dụng (SHA-256)', value: appVal, color: PALETTE.entertainment }
                    ]
                    : [],
                'Không có lượt bị chặn trong khoảng thời gian này.',
                'lượt',
                PALETTE.harmful
            );
            return null;
        }

        clearFallback(canvas);
        const chart = new global.Chart(canvas.getContext('2d'), {
            type: 'doughnut',
            data: {
                labels: ['Chặn Web (DNS Sinkhole)', 'Chặn Ứng dụng (SHA-256)'],
                datasets: [
                    {
                        data: [webVal, appVal],
                        backgroundColor: [PALETTE.harmful, PALETTE.entertainment],
                        borderWidth: 2,
                        borderColor: '#FFFFFF'
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '64%',
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { boxWidth: 12, usePointStyle: true }
                    },
                    tooltip: commonTooltip()
                }
            }
        });
        instances.set('blockedBreakdown', chart);
        return chart;
    }

    function renderAll(report, elements) {
        const els = elements || {};
        renderDailyUsageChart(
            els.dailyCanvas,
            report.daily_usage,
            report.daily_limit_minutes,
            report.weekend_limit_minutes,
            els.dailyBlocksCanvas
        );
        renderTopAppsChart(els.topAppsCanvas, report.top_apps);
        renderTopDomainsChart(els.topDomainsCanvas, report.top_domains);
        renderBlockedBreakdownChart(
            els.blockedCanvas,
            report.web_blocked_count,
            report.app_blocked_count
        );
    }

    function destroyAll() {
        Array.from(instances.keys()).forEach(destroyChart);
    }

    global.OpenGuardCharts = {
        PALETTE,
        CATEGORY_CHART_SERIES,
        renderAll,
        renderTrendComparisonChart,
        renderHourlyAreaChart,
        renderHourlyStackedChart,
        renderCategorySunburstChart,
        renderDailyUsageChart,
        renderTopAppsChart,
        renderTopDomainsChart,
        renderBlockedBreakdownChart,
        destroyAll
    };
})(window);
