/**
 * OpenGuard Kids — Biểu đồ Thống kê Hoạt động (Chart.js responsive + offline fallback).
 * Phân hệ: dashboard/static/js/charts.js (TV2 - Phú, F3).
 *
 * Bảo mật: Không sử dụng innerHTML với dữ liệu động để chống XSS.
 */
(function initOpenGuardCharts(global) {
    'use strict';

    const PALETTE = {
        primary: '#2563eb',
        primarySoft: 'rgba(37, 99, 235, 0.22)',
        teal: '#0f766e',
        tealSoft: 'rgba(15, 118, 110, 0.82)',
        emerald: '#059669',
        crimson: '#dc2626',
        crimsonSoft: 'rgba(220, 38, 38, 0.78)',
        amber: '#d97706',
        slate: '#475569',
        grid: 'rgba(148, 163, 184, 0.28)'
    };

    const instances = new Map();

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
            fillEl.style.width = Math.max(2, (val / maxVal) * 100).toFixed(1) + '%';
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
            backgroundColor: '#0f172a',
            titleColor: '#f8fafc',
            bodyColor: '#e2e8f0',
            padding: 10,
            cornerRadius: 8
        };
    }

    function renderDailyUsageChart(canvas, dailyUsage, dailyLimitMinutes) {
        if (!canvas) {
            return null;
        }
        destroyChart('daily');
        const points = Array.isArray(dailyUsage) ? dailyUsage : [];
        const hasAnyValue = points.some(
            (p) => (Number(p.active_minutes) || 0) > 0 || (Number(p.blocked_count) || 0) > 0
        );

        if (!hasChartJs()) {
            renderFallbackBars(
                canvas,
                hasAnyValue
                    ? points.map((p) => ({
                        label: shortDateLabel(p.date),
                        value: Number(p.active_minutes) || 0,
                        color: PALETTE.primary
                    }))
                    : [],
                'Chưa có thời lượng sử dụng trong khoảng này.',
                'phút',
                PALETTE.primary
            );
            return null;
        }

        clearFallback(canvas);
        const labels = points.map((p) => shortDateLabel(p.date));
        const activeData = points.map((p) => Number(p.active_minutes) || 0);
        const blockedData = points.map((p) => Number(p.blocked_count) || 0);
        const limitVal = Math.max(0, Number(dailyLimitMinutes) || 0);

        const datasets = [
            {
                type: 'bar',
                label: 'Thời lượng (phút)',
                data: activeData,
                backgroundColor: PALETTE.primary,
                borderRadius: 6,
                maxBarThickness: 38,
                yAxisID: 'yMinutes'
            },
            {
                type: 'line',
                label: 'Lượt bị chặn',
                data: blockedData,
                borderColor: PALETTE.crimson,
                backgroundColor: PALETTE.crimsonSoft,
                borderWidth: 2.2,
                pointRadius: 3.5,
                tension: 0.25,
                yAxisID: 'yBlocked'
            }
        ];

        if (limitVal > 0 && labels.length > 0) {
            datasets.push({
                type: 'line',
                label: 'Hạn mức ngày (' + limitVal + 'p)',
                data: labels.map(() => limitVal),
                borderColor: PALETTE.amber,
                borderDash: [6, 5],
                borderWidth: 1.8,
                pointRadius: 0,
                fill: false,
                yAxisID: 'yMinutes'
            });
        }

        const chart = new global.Chart(canvas.getContext('2d'), {
            data: { labels, datasets },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: { mode: 'index', intersect: false },
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { boxWidth: 12, usePointStyle: true }
                    },
                    tooltip: commonTooltip()
                },
                scales: {
                    x: { grid: { display: false } },
                    yMinutes: {
                        type: 'linear',
                        position: 'left',
                        beginAtZero: true,
                        title: { display: true, text: 'Phút' },
                        grid: { color: PALETTE.grid }
                    },
                    yBlocked: {
                        type: 'linear',
                        position: 'right',
                        beginAtZero: true,
                        ticks: { precision: 0 },
                        title: { display: true, text: 'Lượt chặn' },
                        grid: { drawOnChartArea: false }
                    }
                }
            }
        });
        instances.set('daily', chart);
        return chart;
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
                    label: item.subject,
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
                labels: list.map((item) => item.subject),
                datasets: [
                    {
                        label: opts.datasetLabel,
                        data: list.map(valueGetter),
                        backgroundColor: opts.color,
                        borderRadius: 5,
                        maxBarThickness: 26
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
            color: PALETTE.tealSoft,
            emptyText: 'Chưa ghi nhận dữ liệu ứng dụng (NT2).',
            valueGetter: (item) => Number(item.total_minutes) || 0
        });
    }

    function renderTopDomainsChart(canvas, topDomains) {
        const list = Array.isArray(topDomains) ? topDomains : [];
        const hasMinutes = list.some((i) => (Number(i.total_minutes) || 0) > 0);
        return renderHorizontalBarChart('topDomains', canvas, list, {
            datasetLabel: hasMinutes ? 'Thời lượng (phút)' : 'Số sự kiện',
            unitLabel: hasMinutes ? 'phút' : 'lượt',
            color: PALETTE.primary,
            integerAxis: !hasMinutes,
            emptyText: 'Chưa ghi nhận dữ liệu tên miền (FQDN).',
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
                        { label: 'Chặn Web (DNS Sinkhole)', value: webVal, color: PALETTE.crimson },
                        { label: 'Chặn Ứng dụng (SHA-256)', value: appVal, color: PALETTE.amber }
                    ]
                    : [],
                'Không có lượt bị chặn trong khoảng thời gian này.',
                'lượt',
                PALETTE.crimson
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
                        backgroundColor: [PALETTE.crimson, PALETTE.amber],
                        borderWidth: 2,
                        borderColor: '#ffffff'
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '62%',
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
            report.daily_limit_minutes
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
        renderAll,
        renderDailyUsageChart,
        renderTopAppsChart,
        renderTopDomainsChart,
        renderBlockedBreakdownChart,
        destroyAll
    };
})(window);
