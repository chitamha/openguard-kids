const { test } = require('node:test');
const assert = require('node:assert/strict');
const { OGKMay } = require('../../dashboard/static/js/may_assistant.js');
const { ScheduleMatrixEditor } = require('../../dashboard/static/js/matrix_editor.js');

test('child quota boundary, curfew and sent confirmation', () => {
    const mood = (remainingMinutes, extra = {}) => OGKMay.evaluatePersonaAndState({
        user: { role: 'child-view' }, usedMinutes: 5, remainingMinutes, ...extra
    }).mood;
    assert.equal(mood(15), 'happy');
    assert.equal(mood(14.99), 'soon');
    assert.equal(mood(0), 'rest');
    assert.equal(mood(10, { isCurfew: true }), 'rest');
    assert.equal(mood(10, { page: 'block', isCurfew: true, justSentRequest: true }), 'sent');
    assert.equal(OGKMay.resolvePersona({ page: 'block' }), 'child');
});

test('parent guidance responds to pending requests, pairing and unsaved edits', () => {
    const mood = extra => OGKMay.evaluatePersonaAndState({
        page: 'dashboard', dataReady: true, childrenCount: 1, ...extra
    }).mood;
    assert.equal(mood({ childrenCount: 0 }), 'hello');
    assert.equal(mood({ devicesCount: 0 }), 'radar');
    assert.equal(mood({ devicesCount: 1, wsStatus: 'CONNECTING' }), 'radar');
    assert.equal(mood({ pendingRequestsCount: 1 }), 'soon');
    assert.equal(mood({ pendingRequestsCount: 1, hasUnsavedChanges: true }), 'unsaved');
});

test('familiarity comes from real activity or a completed tour for the same role', () => {
    assert.equal(OGKMay.computeFamiliarity({ policyVersion: 1 }), false);
    assert.equal(OGKMay.computeFamiliarity({ policyVersion: 2 }), true);
    assert.equal(OGKMay.computeFamiliarity({ devicesCount: 1 }), true);
    assert.equal(OGKMay.computeFamiliarity({ page: 'child_view', myRequestsCount: 1 }), true);
    const previous = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
    try {
        Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: {
            getItem: key => key === OGKMay.STORAGE_KEYS.PARENT_TOUR_DONE ? '1' : null
        } });
        assert.equal(OGKMay.computeFamiliarity({}), true);
        assert.equal(OGKMay.computeFamiliarity({ page: 'child_view' }), false);
    } finally {
        if (previous) Object.defineProperty(globalThis, 'localStorage', previous);
        else delete globalThis.localStorage;
    }
});

test('preset preview changes only desktop and mobile decorations until applied', () => {
    const cell = () => ({ dataset: {}, classList: { add() {} }, setAttribute() {} });
    class Editor extends ScheduleMatrixEditor {
        _render() {
            this.cells = [[cell(), cell()]];
            this.mobileSlots = [cell(), cell()];
        }
    }
    const changes = [];
    const previews = [];
    const editor = new Editor({}, {
        initialBitstring: '01'.repeat(168),
        onChange: bits => changes.push(bits),
        onPreviewChange: summary => previews.push(summary)
    });
    for (const preset of ['school_hours', 'weekend_relax', 'bedtime_curfew', 'allow_all', 'block_all']) {
        const before = editor.getBitstring();
        const summary = editor.previewPreset(preset);
        assert.equal(editor.getBitstring(), before);
        assert.equal(summary.netHours, summary.targetAllowedHours - 84);
        assert.equal(editor.mobileSlots[1].dataset.ghost, preset === 'allow_all' ? undefined : 'block');
        editor.clearPreview();
        assert.equal(editor.mobileSlots[1].dataset.ghost, undefined);
        assert.equal(previews.at(-1), null);
    }
    assert.deepEqual(changes, []);
    assert.equal(editor.previewPreset('allow_all').addedSlots, 168);
    assert.equal(editor.mobileSlots[0].dataset.ghost, 'allow');
    editor.applyPreset('allow_all');
    assert.deepEqual(changes, ['1'.repeat(336)]);
    assert.equal(editor.previewPreset('block_all').removedHours, 168);
    editor.setBitstring('0'.repeat(336));
    assert.equal(previews.at(-1), null);
});
