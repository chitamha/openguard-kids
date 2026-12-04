/**
 * OpenGuard Kids (OGK) - 7x48 (336-bit) Schedule Matrix Drag-Select Editor
 * Compatible with server/app/schemas/policy.py and agent/core/schedule_matrix.py:
 * - Row 0..6: Monday .. Sunday
 * - Col 0..47: 30-minute slots (00:00 .. 23:30)
 * - '1' = allowed, '0' = curfew/locked
 */

const DAY_LABELS = [
    'Thứ 2',
    'Thứ 3',
    'Thứ 4',
    'Thứ 5',
    'Thứ 6',
    'Thứ 7',
    'Chủ Nhật'
];
const DAYS_PER_WEEK = 7;
const BLOCKS_PER_DAY = 48;
const TOTAL_BITS = DAYS_PER_WEEK * BLOCKS_PER_DAY;

class ScheduleMatrixEditor {
    constructor(container, options = {}) {
        if (!container) {
            throw new Error('ScheduleMatrixEditor requires a valid container.');
        }
        this.container = container;
        this.onChange = typeof options.onChange === 'function' ? options.onChange : () => {};
        this.grid = this._createGrid(true);
        this.cells = [];

        this.isDragging = false;
        this.dragStart = null;
        this.dragEnd = null;
        this.dragTargetValue = true;

        this._boundPointerMove = this._handlePointerMove.bind(this);
        this._boundPointerUp = this._handlePointerUp.bind(this);

        if (options.initialBitstring) {
            this.setBitstring(options.initialBitstring);
        } else {
            this._render();
        }
    }

    _createGrid(fillValue) {
        return Array.from({ length: DAYS_PER_WEEK }, () =>
            Array.from({ length: BLOCKS_PER_DAY }, () => Boolean(fillValue))
        );
    }

    _formatSlotTime(blockIdx) {
        const hour = String(Math.floor(blockIdx / 2)).padStart(2, '0');
        const min = blockIdx % 2 === 0 ? '00' : '30';
        return `${hour}:${min}`;
    }

    setBitstring(bitstring) {
        const cleaned = String(bitstring || '').trim();
        if (cleaned.length !== TOTAL_BITS || /[^01]/.test(cleaned)) {
            this.grid = this._createGrid(true);
        } else {
            this.grid = Array.from({ length: DAYS_PER_WEEK }, (_, dayIdx) =>
                Array.from({ length: BLOCKS_PER_DAY }, (__, blockIdx) =>
                    cleaned[dayIdx * BLOCKS_PER_DAY + blockIdx] === '1'
                )
            );
        }
        this._render();
    }

    getBitstring() {
        return this.grid
            .map((row) => row.map((allowed) => (allowed ? '1' : '0')).join(''))
            .join('');
    }

    getGrid() {
        return this.grid.map((row) => row.slice());
    }

    getStats() {
        let allowedSlots = 0;
        for (let d = 0; d < DAYS_PER_WEEK; d += 1) {
            for (let b = 0; b < BLOCKS_PER_DAY; b += 1) {
                if (this.grid[d][b]) {
                    allowedSlots += 1;
                }
            }
        }
        return {
            allowedSlots,
            blockedSlots: TOTAL_BITS - allowedSlots,
            allowedHours: allowedSlots * 0.5
        };
    }

    setAll(allowed) {
        this.grid = this._createGrid(Boolean(allowed));
        this._refreshCells();
        this.onChange(this.getBitstring());
    }

    applyPreset(presetName) {
        if (presetName === 'allow_all') {
            this.setAll(true);
            return;
        }
        if (presetName === 'block_all') {
            this.setAll(false);
            return;
        }
        if (presetName === 'school_hours') {
            // 07:00 (14) -> 21:30 (43) allowed every day
            for (let d = 0; d < DAYS_PER_WEEK; d += 1) {
                for (let b = 0; b < BLOCKS_PER_DAY; b += 1) {
                    this.grid[d][b] = b >= 14 && b < 43;
                }
            }
            this._refreshCells();
            this.onChange(this.getBitstring());
            return;
        }
        if (presetName === 'weekday_study') {
            // Mon-Fri: 07:00-21:00 (14..41), Sat-Sun: 07:00-22:00 (14..43)
            for (let d = 0; d < DAYS_PER_WEEK; d += 1) {
                const endBlock = d < 5 ? 42 : 44;
                for (let b = 0; b < BLOCKS_PER_DAY; b += 1) {
                    this.grid[d][b] = b >= 14 && b < endBlock;
                }
            }
            this._refreshCells();
            this.onChange(this.getBitstring());
        }
    }

    _render() {
        this.container.textContent = '';
        this.cells = Array.from({ length: DAYS_PER_WEEK }, () => new Array(BLOCKS_PER_DAY));

        const gridEl = document.createElement('div');
        gridEl.className = 'matrix-grid';

        const corner = document.createElement('div');
        corner.className = 'matrix-corner';
        corner.textContent = 'Thứ \\ Giờ';
        gridEl.appendChild(corner);

        for (let b = 0; b < BLOCKS_PER_DAY; b += 2) {
            const label = document.createElement('div');
            label.className = 'matrix-hour-label';
            label.textContent = String(b / 2).padStart(2, '0');
            gridEl.appendChild(label);
        }

        for (let d = 0; d < DAYS_PER_WEEK; d += 1) {
            const dayEl = document.createElement('div');
            dayEl.className = 'matrix-day-label';
            dayEl.textContent = DAY_LABELS[d];
            gridEl.appendChild(dayEl);

            for (let b = 0; b < BLOCKS_PER_DAY; b += 1) {
                const cell = document.createElement('div');
                cell.className = 'matrix-cell';
                cell.dataset.day = String(d);
                cell.dataset.block = String(b);
                cell.tabIndex = 0;
                cell.title = `${DAY_LABELS[d]} ${this._formatSlotTime(b)}`;
                cell.setAttribute('role', 'gridcell');

                cell.addEventListener('pointerdown', (ev) => this._startDrag(d, b, ev));
                cell.addEventListener('keydown', (ev) => {
                    if (ev.key === 'Enter' || ev.key === ' ') {
                        ev.preventDefault();
                        this.grid[d][b] = !this.grid[d][b];
                        this._refreshCells();
                        this.onChange(this.getBitstring());
                    }
                });

                this.cells[d][b] = cell;
                gridEl.appendChild(cell);
            }
        }

        this.container.appendChild(gridEl);
        this._refreshCells();
    }

    _startDrag(dayIdx, blockIdx, event) {
        if (event.button !== undefined && event.button !== 0) {
            return;
        }
        event.preventDefault();
        this.isDragging = true;
        this.dragStart = { day: dayIdx, block: blockIdx };
        this.dragEnd = { day: dayIdx, block: blockIdx };
        this.dragTargetValue = !this.grid[dayIdx][blockIdx];

        document.addEventListener('pointermove', this._boundPointerMove);
        document.addEventListener('pointerup', this._boundPointerUp);
        document.addEventListener('pointercancel', this._boundPointerUp);
        this._refreshCells();
    }

    _handlePointerMove(event) {
        if (!this.isDragging) {
            return;
        }
        const target = document.elementFromPoint(event.clientX, event.clientY);
        if (!target || !target.dataset || target.dataset.day === undefined) {
            return;
        }
        const d = Number(target.dataset.day);
        const b = Number(target.dataset.block);
        if (!Number.isNaN(d) && !Number.isNaN(b)) {
            this.dragEnd = { day: d, block: b };
            this._refreshCells();
        }
    }

    _handlePointerUp() {
        if (!this.isDragging) {
            return;
        }
        document.removeEventListener('pointermove', this._boundPointerMove);
        document.removeEventListener('pointerup', this._boundPointerUp);
        document.removeEventListener('pointercancel', this._boundPointerUp);

        const bounds = this._getSelectionBounds();
        if (bounds) {
            for (let d = bounds.minDay; d <= bounds.maxDay; d += 1) {
                for (let b = bounds.minBlock; b <= bounds.maxBlock; b += 1) {
                    this.grid[d][b] = this.dragTargetValue;
                }
            }
        }

        this.isDragging = false;
        this.dragStart = null;
        this.dragEnd = null;
        this._refreshCells();
        this.onChange(this.getBitstring());
    }

    _getSelectionBounds() {
        if (!this.dragStart || !this.dragEnd) {
            return null;
        }
        return {
            minDay: Math.min(this.dragStart.day, this.dragEnd.day),
            maxDay: Math.max(this.dragStart.day, this.dragEnd.day),
            minBlock: Math.min(this.dragStart.block, this.dragEnd.block),
            maxBlock: Math.max(this.dragStart.block, this.dragEnd.block)
        };
    }

    _refreshCells() {
        const bounds = this.isDragging ? this._getSelectionBounds() : null;
        for (let d = 0; d < DAYS_PER_WEEK; d += 1) {
            for (let b = 0; b < BLOCKS_PER_DAY; b += 1) {
                const cell = this.cells[d][b];
                if (!cell) {
                    continue;
                }
                const inSelection = Boolean(
                    bounds &&
                    d >= bounds.minDay &&
                    d <= bounds.maxDay &&
                    b >= bounds.minBlock &&
                    b <= bounds.maxBlock
                );

                cell.className = 'matrix-cell ' + (this.grid[d][b] ? 'allowed' : 'blocked');
                if (inSelection) {
                    cell.classList.add(this.dragTargetValue ? 'preview-allow' : 'preview-block');
                }
                cell.setAttribute('aria-selected', String(this.grid[d][b]));
            }
        }
    }
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = { ScheduleMatrixEditor };
}
if (typeof window !== 'undefined') {
    window.ScheduleMatrixEditor = ScheduleMatrixEditor;
}
