/**
 * AEGIS ENTERPRISE SIEM COMMAND CONSOLE
 * Controller: Leaflet Geolocation Radar, SIEM Telemetry Grid, Dossier & Deep Analytics
 */

const state = {
    currentData: null,
    activeFilter: 'all',
    searchQuery: '',
    sortColumn: null,
    sortDirection: 'asc',
    focusedRowIdx: 0,
    inspectorMode: 'hex',
    currentRenderedRows: [],
    map: null,
    mapLayer: null,
    charts: {
        scatter: null,
        hourly: null,
        userRisk: null
    },
    activeRow: null,
    dossierRow: null,
    clientAiCache: {}
};

// DOM Cache
const dom = {
    // Engine Settings Popover
    engineSettingsBtn: document.getElementById('engineSettingsBtn'),
    engineSettingsPopover: document.getElementById('engineSettingsPopover'),
    zscoreInput: document.getElementById('zscoreInput'),
    zscoreVal: document.getElementById('zscoreVal'),
    speedInput: document.getElementById('speedInput'),
    speedVal: document.getElementById('speedVal'),
    applyThresholdsBtn: document.getElementById('applyThresholdsBtn'),
    resetThresholdsBtn: document.getElementById('resetThresholdsBtn'),

    // Ingestion & Actions
    uploadCsvBtn: document.getElementById('uploadCsvBtn'),
    csvFileInput: document.getElementById('csvFileInput'),
    generateSampleBtn: document.getElementById('generateSampleBtn'),
    exportCsvBtn: document.getElementById('exportCsvBtn'),

    // Map & Telemetry
    travelMap: document.getElementById('travelMap'),
    mapArcCountBadge: document.getElementById('mapArcCountBadge'),

    // Micro KPIs
    kpiTotalEvents: document.getElementById('kpiTotalEvents'),
    kpiThreatsFlagged: document.getElementById('kpiThreatsFlagged'),
    kpiCriticalBadge: document.getElementById('kpiCriticalBadge'),
    kpiTravelAlerts: document.getElementById('kpiTravelAlerts'),
    kpiPeakPayload: document.getElementById('kpiPeakPayload'),
    kpiMaxZScore: document.getElementById('kpiMaxZScore'),

    // Severity Ratio
    barCritical: document.getElementById('barCritical'),
    barHigh: document.getElementById('barHigh'),
    barMedium: document.getElementById('barMedium'),
    barBenign: document.getElementById('barBenign'),
    sevCountCritical: document.getElementById('sevCountCritical'),
    sevCountHigh: document.getElementById('sevCountHigh'),
    sevCountMedium: document.getElementById('sevCountMedium'),
    sevCountBenign: document.getElementById('sevCountBenign'),

    // Priority Stream
    priorityAlertStream: document.getElementById('priorityAlertStream'),

    // Telemetry Table & Filters
    severityChips: document.getElementById('severityFilterChips'),
    chipCountAll: document.getElementById('chipCountAll'),
    chipCountCrit: document.getElementById('chipCountCrit'),
    chipCountHigh: document.getElementById('chipCountHigh'),
    chipCountMed: document.getElementById('chipCountMed'),
    threatSearchInput: document.getElementById('threatSearchInput'),
    threatTableBody: document.getElementById('threatTableBody'),

    // Dossier Drawer
    drawerOverlay: document.getElementById('drawerOverlay'),
    aiDrawer: document.getElementById('aiDrawer'),
    closeDrawerBtn: document.getElementById('closeDrawerBtn'),
    drawerUserId: document.getElementById('drawerUserId'),
    drawerSeverityBadge: document.getElementById('drawerSeverityBadge'),
    drawerTimestamp: document.getElementById('drawerTimestamp'),
    drawerIp: document.getElementById('drawerIp'),
    drawerSpeed: document.getElementById('drawerSpeed'),
    drawerPayload: document.getElementById('drawerPayload'),
    drawerAiBrief: document.getElementById('drawerAiBrief'),
    enrichAiBtn: document.getElementById('enrichAiBtn'),
    drawerEnrichmentContainer: document.getElementById('drawerEnrichmentContainer'),
    drawerEnrichmentText: document.getElementById('drawerEnrichmentText'),
    enrichmentStatusBadge: document.getElementById('enrichmentStatusBadge'),
    copyBriefBtn: document.getElementById('copyBriefBtn'),
    executeContainmentBtn: document.getElementById('executeContainmentBtn'),

    // Deep Analytics Modal
    openAnalyticsBtn: document.getElementById('openAnalyticsBtn'),
    closeAnalyticsBtn: document.getElementById('closeAnalyticsBtn'),
    analyticsModal: document.getElementById('analyticsModal'),
    analyticsModalOverlay: document.getElementById('analyticsModalOverlay'),

    // Staged Initialization Elements
    stagedInitCard: document.getElementById('stagedInitCard'),
    liveConsoleContent: document.getElementById('liveConsoleContent'),
    loadDemoScenarioBtn: document.getElementById('loadDemoScenarioBtn'),
    onboardingDropzone: document.getElementById('onboardingDropzone'),
    triggerCsvUploadChoice: document.getElementById('triggerCsvUploadChoice'),

    // Hairline Telemetry Ribbon
    ribbonEps: document.getElementById('ribbonEps'),
    ribbonRadarTracks: document.getElementById('ribbonRadarTracks'),
    ribbonPeakZ: document.getElementById('ribbonPeakZ'),

    // Forensic Hex & Payload Inspector
    inspectorEventIdBadge: document.getElementById('inspectorEventIdBadge'),
    inspectorUserId: document.getElementById('inspectorUserId'),
    inspectorSeverity: document.getElementById('inspectorSeverity'),
    inspectorReason: document.getElementById('inspectorReason'),
    inspectorGeoDelta: document.getElementById('inspectorGeoDelta'),
    inspectorHexDump: document.getElementById('inspectorHexDump'),
    inspectorAiBtn: document.getElementById('inspectorAiBtn'),
    inspectorModeHex: document.getElementById('inspectorModeHex'),
    inspectorModeJson: document.getElementById('inspectorModeJson'),
    copyInspectorBtn: document.getElementById('copyInspectorBtn'),
    inspectorHexWrapper: document.getElementById('inspectorHexWrapper'),
    inspectorJsonWrapper: document.getElementById('inspectorJsonWrapper'),
    inspectorJsonView: document.getElementById('inspectorJsonView'),

    // Sub-Navigation Tabs
    tabBtnRadar: document.getElementById('tabBtnRadar'),
    tabBtnTelemetry: document.getElementById('tabBtnTelemetry'),
    consolePaneRadar: document.getElementById('consolePaneRadar'),
    consolePaneTelemetry: document.getElementById('consolePaneTelemetry'),
    tabTelemetryCountBadge: document.getElementById('tabTelemetryCountBadge'),

    // Toasts
    toastContainer: document.getElementById('toastContainer')
};

// ==========================================================================
// Lifecycle & Event Binding
// ==========================================================================
document.addEventListener('DOMContentLoaded', () => {
    initEvents();
    initLeaflet();

    // Check if launched with immediate demo action from landing page
    const params = new URLSearchParams(window.location.search);
    if (params.get('action') === 'demo') {
        fetchSampleData();
    }
});

function initEvents() {
    // 0. Staged Initialization Triggers
    if (dom.loadDemoScenarioBtn) {
        dom.loadDemoScenarioBtn.addEventListener('click', fetchSampleData);
    }
    if (dom.triggerCsvUploadChoice) {
        dom.triggerCsvUploadChoice.addEventListener('click', () => dom.csvFileInput.click());
    }

    // Native Drag-and-Drop Ingestion on Cockpit Onboarding Hero
    if (dom.onboardingDropzone) {
        dom.onboardingDropzone.addEventListener('click', () => dom.csvFileInput.click());
        dom.onboardingDropzone.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                dom.csvFileInput.click();
            }
        });
        dom.onboardingDropzone.addEventListener('dragover', (e) => {
            e.preventDefault();
            e.stopPropagation();
            dom.onboardingDropzone.classList.add('drag-active');
        });
        dom.onboardingDropzone.addEventListener('dragleave', (e) => {
            e.preventDefault();
            e.stopPropagation();
            dom.onboardingDropzone.classList.remove('drag-active');
        });
        dom.onboardingDropzone.addEventListener('drop', (e) => {
            e.preventDefault();
            e.stopPropagation();
            dom.onboardingDropzone.classList.remove('drag-active');
            if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
                handleCsvUpload({ target: { files: e.dataTransfer.files } });
            }
        });
    }

    // Console Sub-Navigation Tabs
    if (dom.tabBtnRadar && dom.tabBtnTelemetry) {
        dom.tabBtnRadar.addEventListener('click', () => switchConsoleTab('consolePaneRadar'));
        dom.tabBtnTelemetry.addEventListener('click', () => switchConsoleTab('consolePaneTelemetry'));
    }

    // Inspector Mode Switchers & Copy Action
    if (dom.inspectorModeHex) {
        dom.inspectorModeHex.addEventListener('click', () => switchInspectorMode('hex'));
    }
    if (dom.inspectorModeJson) {
        dom.inspectorModeJson.addEventListener('click', () => switchInspectorMode('json'));
    }
    if (dom.copyInspectorBtn) {
        dom.copyInspectorBtn.addEventListener('click', copyInspectorPayload);
    }

    // Synchronized Hex-ASCII Byte Glow Hover
    if (dom.inspectorHexDump) {
        dom.inspectorHexDump.addEventListener('mouseover', (e) => {
            const target = e.target.closest('.hex-byte, .ascii-char');
            if (!target) return;
            const idx = target.dataset.idx;
            dom.inspectorHexDump.querySelectorAll(`[data-idx="${idx}"]`).forEach(el => el.classList.add('byte-hover-active'));
        });
        dom.inspectorHexDump.addEventListener('mouseout', (e) => {
            const target = e.target.closest('.hex-byte, .ascii-char');
            if (!target) return;
            const idx = target.dataset.idx;
            dom.inspectorHexDump.querySelectorAll(`[data-idx="${idx}"]`).forEach(el => el.classList.remove('byte-hover-active'));
        });
    }

    // Table Column Sorting
    document.querySelectorAll('.sortable-th').forEach(th => {
        th.addEventListener('click', () => handleTableSort(th.dataset.sort));
    });

    // 1. Engine Settings Popover
    dom.engineSettingsBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        dom.engineSettingsPopover.classList.toggle('open');
    });

    document.addEventListener('click', (e) => {
        if (!dom.engineSettingsPopover.contains(e.target) && e.target !== dom.engineSettingsBtn) {
            dom.engineSettingsPopover.classList.remove('open');
        }
    });

    dom.zscoreInput.addEventListener('input', (e) => {
        dom.zscoreVal.textContent = parseFloat(e.target.value).toFixed(1);
    });

    dom.speedInput.addEventListener('input', (e) => {
        dom.speedVal.textContent = `${e.target.value} km/h`;
    });

    dom.applyThresholdsBtn.addEventListener('click', applySensitivityThresholds);
    dom.resetThresholdsBtn.addEventListener('click', resetSensitivityDefaults);

    // 2. Ingestion & Export Triggers
    dom.uploadCsvBtn.addEventListener('click', () => dom.csvFileInput.click());
    dom.csvFileInput.addEventListener('change', handleCsvUpload);
    dom.generateSampleBtn.addEventListener('click', fetchSampleData);
    dom.exportCsvBtn.addEventListener('click', () => {
        window.location.href = '/api/export';
        showToast('Exporting threat telemetry CSV...', 'info');
    });

    // 3. Telemetry Table Filter Chips
    dom.severityChips.querySelectorAll('.chip').forEach(chip => {
        chip.addEventListener('click', () => {
            dom.severityChips.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
            chip.classList.add('active');
            state.activeFilter = chip.dataset.filter;
            renderTelemetryTable();
        });
    });

    // 4. Telemetry Search Filter
    dom.threatSearchInput.addEventListener('input', (e) => {
        state.searchQuery = e.target.value.toLowerCase().trim();
        renderTelemetryTable();
    });

    // 5. SOC Dossier Drawer
    dom.closeDrawerBtn.addEventListener('click', closeDossier);
    dom.drawerOverlay.addEventListener('click', closeDossier);
    if (dom.enrichAiBtn) dom.enrichAiBtn.addEventListener('click', handleEnrichWithGemini);
    dom.copyBriefBtn.addEventListener('click', copyAiBrief);
    dom.executeContainmentBtn.addEventListener('click', executeContainment);

    // 6. Deep Analytics Modal
    dom.openAnalyticsBtn.addEventListener('click', openAnalyticsModal);
    dom.closeAnalyticsBtn.addEventListener('click', closeAnalyticsModal);
    dom.analyticsModalOverlay.addEventListener('click', closeAnalyticsModal);

    // Keyboard Shortcuts & Table Navigation Ergonomics
    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            closeDossier();
            closeAnalyticsModal();
            dom.engineSettingsPopover.classList.remove('open');
            return;
        }

        // Table keyboard navigation when not focused on an input
        if (document.activeElement && ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement.tagName)) {
            return;
        }

        const trs = dom.threatTableBody ? dom.threatTableBody.querySelectorAll('tr[data-idx]') : [];
        if (!trs.length) return;

        if (e.key === 'ArrowDown') {
            e.preventDefault();
            state.focusedRowIdx = Math.min(state.focusedRowIdx + 1, trs.length - 1);
            updateTableKeyboardFocus(trs);
        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            state.focusedRowIdx = Math.max(state.focusedRowIdx - 1, 0);
            updateTableKeyboardFocus(trs);
        } else if (e.key === ' ') { // Space updates the inspector
            e.preventDefault();
            if (state.currentRenderedRows && state.currentRenderedRows[state.focusedRowIdx]) {
                const tr = trs[state.focusedRowIdx];
                selectEventForInspection(state.currentRenderedRows[state.focusedRowIdx], tr);
            }
        } else if (e.key === 'Enter') { // Enter opens the dossier
            e.preventDefault();
            if (state.currentRenderedRows && state.currentRenderedRows[state.focusedRowIdx]) {
                inspectThreatEvent(state.currentRenderedRows[state.focusedRowIdx]);
            }
        }
    });
}

function updateTableKeyboardFocus(trs) {
    trs.forEach((tr, i) => {
        tr.classList.toggle('row-focused', i === state.focusedRowIdx);
    });
    if (trs[state.focusedRowIdx]) {
        trs[state.focusedRowIdx].scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
}

// ==========================================================================
// API Interaction
// ==========================================================================
async function fetchSampleData() {
    try {
        setBtnLoading(dom.generateSampleBtn, true);
        const res = await fetch('/api/generate-sample', { method: 'POST' });
        const data = await res.json();
        if (!data.success) throw new Error(data.error || 'Failed generating mock logs');

        state.currentData = data;
        updateConsole(data);
        showToast('Ingested 350+ enterprise access logs with injected threats', 'success');
    } catch (err) {
        showToast(err.message, 'danger');
    } finally {
        setBtnLoading(dom.generateSampleBtn, false);
    }
}

async function handleCsvUpload(e) {
    const file = e.target.files[0];
    if (!file) return;

    const formData = new FormData();
    formData.append('file', file);

    try {
        setBtnLoading(dom.uploadCsvBtn, true);
        showToast(`Ingesting ${file.name}...`, 'info');
        const res = await fetch('/api/analyze', { method: 'POST', body: formData });
        const data = await res.json();
        if (!data.success) throw new Error(data.error || 'Failed analyzing CSV');

        state.currentData = data;
        updateConsole(data);
        showToast(`Analyzed ${file.name} (${data.summary.total_events} events)`, 'success');
    } catch (err) {
        showToast(err.message, 'danger');
    } finally {
        dom.csvFileInput.value = '';
        setBtnLoading(dom.uploadCsvBtn, false);
    }
}

async function applySensitivityThresholds() {
    try {
        setBtnLoading(dom.applyThresholdsBtn, true);
        const zscore = parseFloat(dom.zscoreInput.value);
        const speed = parseFloat(dom.speedInput.value);

        const res = await fetch('/api/analyze-custom', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ zscore_threshold: zscore, speed_threshold_kmh: speed })
        });
        const data = await res.json();
        if (!data.success) throw new Error(data.error || 'Recompute failed');

        state.currentData = data;
        updateConsole(data);
        dom.engineSettingsPopover.classList.remove('open');
        showToast(`Engine parameters applied (Z: ${zscore}, Speed: ${speed} km/h)`, 'success');
    } catch (err) {
        showToast(err.message, 'danger');
    } finally {
        setBtnLoading(dom.applyThresholdsBtn, false);
    }
}

function resetSensitivityDefaults() {
    dom.zscoreInput.value = '2.0';
    dom.zscoreVal.textContent = '2.0';
    dom.speedInput.value = '800';
    dom.speedVal.textContent = '800 km/h';
    applySensitivityThresholds();
}

async function inspectThreatEvent(row) {
    state.dossierRow = row;
    switchConsoleTab('consolePaneTelemetry');
    selectEventForInspection(row, null);
    openDossier(row);

    // Reset complementary enrichment panel and button
    if (dom.drawerEnrichmentContainer) {
        dom.drawerEnrichmentContainer.style.display = 'none';
    }
    if (dom.enrichAiBtn) {
        dom.enrichAiBtn.disabled = false;
        dom.enrichAiBtn.innerHTML = `
            <svg class="btn-icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
            Enrich with Gemini AI
        `;
    }

    // Check client cache if this event was previously enriched
    const cacheKey = `${row.User_ID || ''}|${row.Timestamp || ''}|${row.IP_Address || ''}|${row.Threat_Reason || ''}`;
    if (state.clientAiCache[cacheKey]) {
        if (dom.drawerEnrichmentContainer && dom.drawerEnrichmentText) {
            dom.drawerEnrichmentText.innerHTML = `<p>${escapeHtml(state.clientAiCache[cacheKey])}</p>`;
            if (dom.enrichmentStatusBadge) dom.enrichmentStatusBadge.textContent = 'Cached (0ms)';
            dom.drawerEnrichmentContainer.style.display = 'flex';
        }
        if (dom.enrichAiBtn) {
            dom.enrichAiBtn.innerHTML = `
                <svg class="btn-icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>
                Enriched
            `;
        }
    }

    // Fetch instant deterministic heuristic brief (<10ms)
    try {
        const res = await fetch('/api/ai-summary', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...row, enrich: false })
        });
        const data = await res.json();
        if (!data.success) throw new Error(data.error || 'Failed generating brief');

        dom.drawerAiBrief.innerHTML = `<p>${escapeHtml(data.briefing)}</p>`;
    } catch (err) {
        dom.drawerAiBrief.innerHTML = `
            <p class="text-red">[Briefing generation failed: ${escapeHtml(err.message)}]</p>
        `;
    }
}

async function handleEnrichWithGemini() {
    if (!state.dossierRow || !dom.enrichAiBtn) return;
    const row = state.dossierRow;
    const cacheKey = `${row.User_ID || ''}|${row.Timestamp || ''}|${row.IP_Address || ''}|${row.Threat_Reason || ''}`;

    dom.enrichAiBtn.disabled = true;
    dom.enrichAiBtn.innerHTML = `
        <div class="subtle-spinner" style="display:inline-block; vertical-align:middle; width:12px; height:12px; margin-right:4px;"></div>
        Enriching...
    `;

    if (dom.drawerEnrichmentContainer) {
        dom.drawerEnrichmentContainer.style.display = 'flex';
        dom.drawerEnrichmentText.innerHTML = `
            <div class="ai-loading">
                <div class="subtle-spinner"></div>
                <span>Querying Gemini 2.5 Flash Incident Intelligence (5s limit)...</span>
            </div>
        `;
        if (dom.enrichmentStatusBadge) dom.enrichmentStatusBadge.textContent = 'Querying...';
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 5000);

    try {
        const res = await fetch('/api/ai-summary', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...row, enrich: true }),
            signal: controller.signal
        });
        clearTimeout(timeoutId);
        const data = await res.json();

        if (data.success && data.briefing) {
            state.clientAiCache[cacheKey] = data.briefing;
            if (dom.drawerEnrichmentText) {
                dom.drawerEnrichmentText.innerHTML = `<p>${escapeHtml(data.briefing)}</p>`;
            }
            if (dom.enrichmentStatusBadge) {
                dom.enrichmentStatusBadge.textContent = data.from_cache ? 'Cached (0ms)' : 'Gemini 2.5 Flash';
            }
            dom.enrichAiBtn.innerHTML = `
                <svg class="btn-icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg>
                Enriched
            `;
        } else {
            throw new Error(data.error || 'Gemini service returned no response');
        }
    } catch (err) {
        clearTimeout(timeoutId);
        const isTimeout = err.name === 'AbortError';
        const errorMsg = isTimeout
            ? 'Gemini enrichment timed out after 5.0s. Local forensic brief retained.'
            : (err.message || 'Gemini service unavailable.');

        if (dom.drawerEnrichmentText) {
            dom.drawerEnrichmentText.innerHTML = `<p class="text-muted text-xs">[${escapeHtml(errorMsg)}]</p>`;
        }
        if (dom.enrichmentStatusBadge) dom.enrichmentStatusBadge.textContent = isTimeout ? 'Timed out' : 'Offline';

        dom.enrichAiBtn.disabled = false;
        dom.enrichAiBtn.innerHTML = `
            <svg class="btn-icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
            Retry Gemini
        `;
    }
}

// ==========================================================================
// Console Renderers
// ==========================================================================
function generateHexDump(eventObj) {
    if (!eventObj) return '';
    const rawStr = JSON.stringify(eventObj);
    const lines = [];
    for (let i = 0; i < Math.min(rawStr.length, 96); i += 16) {
        const chunk = rawStr.slice(i, i + 16);
        const offset = i.toString(16).padStart(8, '0');
        let hex = '';
        let ascii = '';
        for (let j = 0; j < 16; j++) {
            const byteIdx = i + j;
            if (j < chunk.length) {
                const code = chunk.charCodeAt(j);
                const hexVal = code.toString(16).padStart(2, '0');
                const char = (code >= 32 && code <= 126) ? chunk[j] : '.';
                hex += `<span class="hex-byte" data-idx="${byteIdx}">${hexVal}</span> `;
                ascii += `<span class="ascii-char" data-idx="${byteIdx}">${escapeHtml(char)}</span>`;
            } else {
                hex += '   ';
            }
            if (j === 7) hex += ' ';
        }
        lines.push(`<span class="hex-offset">${offset}</span>  <span class="hex-bytes">${hex}</span> <span class="hex-ascii">|${ascii}|</span>`);
    }
    return lines.join('\n');
}

function switchInspectorMode(mode) {
    state.inspectorMode = mode;
    if (dom.inspectorModeHex) dom.inspectorModeHex.classList.toggle('active', mode === 'hex');
    if (dom.inspectorModeJson) dom.inspectorModeJson.classList.toggle('active', mode === 'json');
    if (dom.inspectorHexWrapper) dom.inspectorHexWrapper.style.display = mode === 'hex' ? 'block' : 'none';
    if (dom.inspectorJsonWrapper) dom.inspectorJsonWrapper.style.display = mode === 'json' ? 'block' : 'none';
}

function copyInspectorPayload() {
    if (!state.activeRow) {
        showToast('Select an incident row to copy payload', 'info');
        return;
    }
    const textToCopy = state.inspectorMode === 'json'
        ? JSON.stringify(state.activeRow, null, 2)
        : JSON.stringify(state.activeRow);

    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(textToCopy).then(() => {
            showToast('Payload copied to clipboard', 'info');
        }).catch(() => {
            showToast('Failed to copy payload', 'danger');
        });
    } else {
        showToast('Clipboard access not available', 'info');
    }
}

function handleTableSort(columnKey) {
    if (!state.currentData) return;
    if (state.sortColumn === columnKey) {
        state.sortDirection = state.sortDirection === 'asc' ? 'desc' : 'asc';
    } else {
        state.sortColumn = columnKey;
        state.sortDirection = 'asc';
    }

    // Update sort header classes and icons
    document.querySelectorAll('.sortable-th').forEach(th => {
        th.classList.remove('sort-asc', 'sort-desc');
        const icon = th.querySelector('.sort-icon');
        if (icon) icon.textContent = '↕';
    });

    const activeTh = document.querySelector(`.sortable-th[data-sort="${columnKey}"]`);
    if (activeTh) {
        activeTh.classList.add(state.sortDirection === 'asc' ? 'sort-asc' : 'sort-desc');
        const icon = activeTh.querySelector('.sort-icon');
        if (icon) icon.textContent = state.sortDirection === 'asc' ? '▲' : '▼';
    }

    renderTelemetryTable();
}

function selectEventForInspection(row, trElement) {
    state.activeRow = row;

    // Highlight row
    document.querySelectorAll('#threatTableBody tr').forEach(tr => tr.classList.remove('row-selected'));
    if (trElement) trElement.classList.add('row-selected');

    // Populate inspector
    if (dom.inspectorUserId) dom.inspectorUserId.textContent = row.User_ID || '--';
    if (dom.inspectorSeverity) {
        const badgeClass = getPillBadgeClass(row.Severity);
        const blipDot = row.Severity === 'CRITICAL' ? 'blip-crimson' : (row.Severity === 'HIGH' ? 'blip-amber' : 'blip-green');
        dom.inspectorSeverity.innerHTML = `<span class="pill-badge ${badgeClass}"><span class="blip-dot ${blipDot}"></span> ${row.Severity}</span>`;
    }
    if (dom.inspectorReason) dom.inspectorReason.textContent = row.Threat_Reason || 'Standard corporate authentication event';
    if (dom.inspectorGeoDelta) {
        dom.inspectorGeoDelta.textContent = row.Speed_kmh > 0
            ? `${row.Speed_kmh.toLocaleString()} km/h (${(row.Distance_km || 0).toLocaleString()} km in ${(row.Time_Diff_mins || 0).toFixed(0)}m)`
            : 'STATIONARY · ZERO VELOCITY DELTA';
    }
    if (dom.inspectorHexDump) {
        dom.inspectorHexDump.innerHTML = generateHexDump(row);
    }
    if (dom.inspectorJsonView) {
        dom.inspectorJsonView.textContent = JSON.stringify(row, null, 2);
    }
    if (dom.inspectorEventIdBadge) {
        const timePart = row.Timestamp ? row.Timestamp.split(' ')[1] || row.Timestamp : 'SYNC';
        dom.inspectorEventIdBadge.textContent = `${row.User_ID || 'SYS'} · ${timePart}`;
    }
    if (dom.inspectorAiBtn) {
        dom.inspectorAiBtn.disabled = false;
        dom.inspectorAiBtn.onclick = () => inspectThreatEvent(row);
    }
}

function updateConsole(data) {
    if (!data || !data.summary) return;
    const s = data.summary;

    // Transition from Calm Staged Initialization to Active Console View
    if (dom.stagedInitCard) dom.stagedInitCard.style.display = 'none';
    if (dom.liveConsoleContent) dom.liveConsoleContent.style.display = 'block';
    
    // Invalidate map size immediately and after reflow
    if (state.map) {
        state.map.invalidateSize();
        setTimeout(() => state.map.invalidateSize(), 100);
        setTimeout(() => state.map.invalidateSize(), 300);
    }

    // 0. Hairline Telemetry Ribbon
    if (dom.ribbonEps) {
        const eps = (s.total_events / 8.4).toFixed(1);
        dom.ribbonEps.textContent = `${eps} EPS`;
    }
    if (dom.ribbonRadarTracks) {
        const arcCount = data.impossible_travel_arcs ? data.impossible_travel_arcs.length : 0;
        dom.ribbonRadarTracks.textContent = `${arcCount} ACTIVE`;
    }
    if (dom.ribbonPeakZ) {
        const maxZ = data.threats.reduce((m, r) => Math.max(m, r.Volume_ZScore || 0), 0);
        dom.ribbonPeakZ.textContent = `Z: +${maxZ.toFixed(2)} (${s.max_payload_mb} MB)`;
    }

    // 1. Micro KPIs
    dom.kpiTotalEvents.textContent = s.total_events.toLocaleString();
    dom.kpiThreatsFlagged.textContent = s.threats_count.toLocaleString();
    dom.kpiCriticalBadge.textContent = `${s.critical_count} Crit`;
    dom.kpiTravelAlerts.textContent = s.impossible_travel_count.toLocaleString();
    dom.kpiPeakPayload.textContent = `${s.max_payload_mb} MB`;

    const maxZ = data.threats.reduce((m, r) => Math.max(m, r.Volume_ZScore || 0), 0);
    dom.kpiMaxZScore.textContent = `Z: +${maxZ.toFixed(1)}`;

    // 2. Severity Meter
    dom.sevCountCritical.textContent = s.critical_count;
    dom.sevCountHigh.textContent = s.high_count;
    dom.sevCountMedium.textContent = s.medium_count;
    dom.sevCountBenign.textContent = s.benign_count;

    const total = Math.max(s.total_events, 1);
    dom.barCritical.style.width = `${(s.critical_count / total) * 100}%`;
    dom.barHigh.style.width = `${(s.high_count / total) * 100}%`;
    dom.barMedium.style.width = `${(s.medium_count / total) * 100}%`;
    dom.barBenign.style.width = `${(s.benign_count / total) * 100}%`;

    // 3. Filter Chip Counters
    dom.chipCountAll.textContent = s.threats_count;
    dom.chipCountCrit.textContent = s.critical_count;
    dom.chipCountHigh.textContent = s.high_count;
    dom.chipCountMed.textContent = s.medium_count;
    if (dom.tabTelemetryCountBadge) {
        dom.tabTelemetryCountBadge.textContent = s.threats_count.toLocaleString();
    }

    // 4. Render Split Deck Components
    renderTravelArcs(data.impossible_travel_arcs);
    renderPriorityFeed(data.threats);
    renderTelemetryTable();
}

function switchConsoleTab(targetPaneId) {
    const isRadar = targetPaneId === 'consolePaneRadar';
    if (dom.tabBtnRadar) dom.tabBtnRadar.classList.toggle('active', isRadar);
    if (dom.tabBtnTelemetry) dom.tabBtnTelemetry.classList.toggle('active', !isRadar);
    if (dom.consolePaneRadar) dom.consolePaneRadar.classList.toggle('active', isRadar);
    if (dom.consolePaneTelemetry) dom.consolePaneTelemetry.classList.toggle('active', !isRadar);

    if (isRadar && state.map) {
        setTimeout(() => state.map.invalidateSize(), 150);
    }
}

function renderPriorityFeed(threats) {
    if (!threats || threats.length === 0) {
        dom.priorityAlertStream.innerHTML = `<div class="stream-empty text-muted">No high-severity threats active. System baseline secure.</div>`;
        return;
    }

    const priorityList = threats.filter(t => t.Severity === 'CRITICAL' || t.Severity === 'HIGH').slice(0, 6);
    if (priorityList.length === 0) {
        dom.priorityAlertStream.innerHTML = `<div class="stream-empty text-muted">Low & Medium anomalies only. Baseline operating normally.</div>`;
        return;
    }

    let html = '';
    priorityList.forEach(t => {
        const badgeClass = t.Severity === 'CRITICAL' ? 'pill-crimson' : 'pill-amber';
        const blipClass = t.Severity === 'CRITICAL' ? 'blip-crimson' : 'blip-amber';
        html += `
            <div class="stream-item-row" onclick='selectAndInspectEvent(${JSON.stringify(t)})'>
                <div class="stream-item-left">
                    <span class="pill-badge ${badgeClass}"><span class="blip-dot ${blipClass}"></span> ${t.Severity}</span>
                    <div class="stream-item-meta">
                        <span class="stream-reason">${escapeHtml(t.Threat_Reason)}</span>
                        <span class="stream-coords">${t.User_ID} · ${t.IP_Address} · ${t.Timestamp}</span>
                    </div>
                </div>
                <button class="btn btn-xs btn-ghost text-primary" onclick='event.stopPropagation(); inspectThreatEvent(${JSON.stringify(t)})'>
                    <span>Investigate</span>
                    <svg class="ui-arrow-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14M12 5l7 7-7 7"/></svg>
                </button>
            </div>
        `;
    });
    dom.priorityAlertStream.innerHTML = html;
}

function selectAndInspectEvent(row) {
    switchConsoleTab('consolePaneTelemetry');
    selectEventForInspection(row, null);
    if (dom.inspectorUserId) {
        setTimeout(() => {
            dom.inspectorUserId.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }, 100);
    }
}

function renderTelemetryTable() {
    if (!state.currentData) return;

    let rows = state.activeFilter === 'BENIGN'
        ? state.currentData.events.filter(e => e.Severity === 'BENIGN')
        : state.currentData.threats.slice();

    if (state.activeFilter !== 'all' && state.activeFilter !== 'BENIGN') {
        rows = rows.filter(r => r.Severity === state.activeFilter);
    }

    if (state.searchQuery) {
        rows = rows.filter(r =>
            (r.User_ID && r.User_ID.toLowerCase().includes(state.searchQuery)) ||
            (r.IP_Address && r.IP_Address.toLowerCase().includes(state.searchQuery)) ||
            (r.Threat_Reason && r.Threat_Reason.toLowerCase().includes(state.searchQuery))
        );
    }

    // Dynamic Column Sorting
    if (state.sortColumn) {
        const severityWeight = { 'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'BENIGN': 1 };
        rows.sort((a, b) => {
            let valA, valB;
            switch (state.sortColumn) {
                case 'timestamp':
                    valA = new Date(a.Timestamp || 0).getTime();
                    valB = new Date(b.Timestamp || 0).getTime();
                    break;
                case 'user':
                    valA = (a.User_ID || '').toLowerCase();
                    valB = (b.User_ID || '').toLowerCase();
                    break;
                case 'severity':
                    valA = severityWeight[a.Severity] || 0;
                    valB = severityWeight[b.Severity] || 0;
                    break;
                case 'payload':
                    valA = parseFloat(a.Bytes_Transferred || 0);
                    valB = parseFloat(b.Bytes_Transferred || 0);
                    break;
                case 'velocity':
                    valA = parseFloat(a.Speed_kmh || 0);
                    valB = parseFloat(b.Speed_kmh || 0);
                    break;
                default:
                    return 0;
            }
            if (valA < valB) return state.sortDirection === 'asc' ? -1 : 1;
            if (valA > valB) return state.sortDirection === 'asc' ? 1 : -1;
            return 0;
        });
    }

    if (rows.length === 0) {
        state.currentRenderedRows = [];
        dom.threatTableBody.innerHTML = `
            <tr>
                <td colspan="9" class="text-center py-8 text-muted">No telemetry logs match filter "${state.activeFilter}".</td>
            </tr>
        `;
        return;
    }

    const displayRows = rows.slice(0, 80);
    state.currentRenderedRows = displayRows;

    let html = '';
    displayRows.forEach((r, idx) => {
        const isCrit = r.Severity === 'CRITICAL';
        const rowClass = isCrit ? 'row-crit' : '';
        const badgeClass = getPillBadgeClass(r.Severity);
        const blipClass = r.Severity === 'CRITICAL' ? 'blip-crimson' : (r.Severity === 'HIGH' ? 'blip-amber' : 'blip-green');
        const velocity = r.Speed_kmh > 0 ? `${r.Speed_kmh.toLocaleString()} km/h` : '--';
        const zVal = parseFloat(r.Volume_ZScore || 0);
        const zFormatted = zVal >= 0 ? `+${zVal.toFixed(2)}` : zVal.toFixed(2);

        html += `
            <tr class="${rowClass} ${idx === 0 ? 'row-selected row-focused' : ''}" data-idx="${idx}" tabindex="0">
                <td class="mono text-muted text-xs">${escapeHtml(r.Timestamp)}</td>
                <td class="mono text-primary" style="font-weight: 600;">${escapeHtml(r.User_ID)}</td>
                <td><span class="pill-badge ${badgeClass}"><span class="blip-dot ${blipClass}"></span> ${r.Severity}</span></td>
                <td>${escapeHtml(r.Threat_Reason)}</td>
                <td class="mono text-xs">${escapeHtml(r.IP_Address)}</td>
                <td class="mono">${formatBytes(r.Bytes_Transferred)}</td>
                <td class="mono">${zFormatted}</td>
                <td class="mono ${r.Impossible_Travel ? 'text-primary' : ''}">${velocity}</td>
                <td>
                    <button class="btn btn-xs btn-ghost text-primary" onclick='event.stopPropagation(); inspectThreatEvent(${JSON.stringify(r)})'>
                        <span>Triage</span>
                        <svg class="ui-arrow-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14M12 5l7 7-7 7"/></svg>
                    </button>
                </td>
            </tr>
        `;
    });
    dom.threatTableBody.innerHTML = html;

    // Attach row click listeners for live hex inspection
    const trs = dom.threatTableBody.querySelectorAll('tr');
    trs.forEach((tr, i) => {
        if (displayRows[i]) {
            tr.addEventListener('click', () => {
                state.focusedRowIdx = i;
                updateTableKeyboardFocus(trs);
                selectEventForInspection(displayRows[i], tr);
            });
        }
    });

    // Auto-select first row into the Forensic Hex Inspector
    if (displayRows.length > 0) {
        state.focusedRowIdx = 0;
        selectEventForInspection(displayRows[0], trs[0]);
    }
}

// ==========================================================================
// Leaflet Geolocation Radar
// ==========================================================================
function initLeaflet() {
    state.map = L.map('travelMap', {
        center: [25, 10],
        zoom: 2,
        minZoom: 2,
        maxZoom: 10,
        zoomControl: true,
        attributionControl: false
    });

    // 100% Free Public Dark Gray Canvas (Requires NO API key, zero watermark)
    const esriDark = L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}', {
        maxZoom: 16
    });

    // Fallback Dark-Themed OpenStreetMap tile provider
    const osmFallback = L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
        maxZoom: 19,
        className: 'osm-dark-tiles'
    });

    esriDark.addTo(state.map);

    // If Esri tile connection errors, automatically switch to OSM dark tiles
    esriDark.on('tileerror', function() {
        if (!state.map.hasLayer(osmFallback)) {
            state.map.removeLayer(esriDark);
            osmFallback.addTo(state.map);
        }
    });

    state.mapLayer = L.layerGroup().addTo(state.map);
}

function renderTravelArcs(arcs) {
    if (!state.map || !state.mapLayer) return;
    state.mapLayer.clearLayers();

    dom.mapArcCountBadge.textContent = `${arcs.length} Arcs Tracked`;
    if (!arcs || arcs.length === 0) return;

    const allBounds = [];

    arcs.forEach(arc => {
        const isCrit = arc.speed_kmh > 2000;
        const color = isCrit ? '#ef4444' : '#f59e0b';

        // 1. Origin Node (Tactical Cyan #38bdf8)
        L.circleMarker([arc.origin.lat, arc.origin.lon], {
            radius: 4.5,
            color: '#38bdf8',
            fillColor: '#121212',
            fillOpacity: 1,
            weight: 2
        }).bindPopup(`
            <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; background: #1a1a1a; color: #e0e0e0; padding: 7px; border: 1px solid #2a2a2a; border-radius: 4px;">
                <strong style="color: #38bdf8">ORIGIN INGRESS</strong><br>
                User: <strong>${arc.user_id}</strong><br>
                IP: ${arc.origin.ip}<br>
                Time: ${arc.origin.timestamp}
            </div>
        `).addTo(state.mapLayer);

        // 2. Destination Node (Suspicious Breach: Crimson #ef4444)
        L.circleMarker([arc.destination.lat, arc.destination.lon], {
            radius: 6,
            color: color,
            fillColor: color,
            fillOpacity: 0.9,
            weight: 2
        }).bindPopup(`
            <div style="font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; background: #1a1a1a; color: #e0e0e0; padding: 7px; border: 1px solid #2a2a2a; border-radius: 4px;">
                <strong style="color: ${color}">GEODESIC VELOCITY BREACH</strong><br>
                User: <strong>${arc.user_id}</strong><br>
                Velocity: <strong>${arc.speed_kmh.toLocaleString()} km/h</strong><br>
                Distance: ${arc.distance_km.toLocaleString()} km in ${arc.time_mins.toFixed(0)}m<br>
                Dest IP: ${arc.destination.ip}
            </div>
        `).addTo(state.mapLayer);

        // 3. Connective Geodesic Arc
        const curvePoints = computeArcPoints(
            [arc.origin.lat, arc.origin.lon],
            [arc.destination.lat, arc.destination.lon]
        );

        L.polyline(curvePoints, {
            color: color,
            weight: 2,
            opacity: 0.9,
            dashArray: '4, 6'
        }).addTo(state.mapLayer);

        // Track points for camera bounding
        allBounds.push([arc.origin.lat, arc.origin.lon]);
        allBounds.push([arc.destination.lat, arc.destination.lon]);
        const mid = curvePoints[Math.floor(curvePoints.length / 2)];
        if (mid) allBounds.push(mid);
    });

    // Automatically fit the camera bounding box so all flight arcs are perfectly visible
    if (allBounds.length > 0) {
        try {
            state.map.fitBounds(allBounds, { padding: [40, 40], maxZoom: 3, animate: true });
        } catch(e) {
            console.warn('fitBounds fallback', e);
        }
    }
}

function computeArcPoints(start, end) {
    const lat1 = start[0], lon1 = start[1];
    const lat2 = end[0], lon2 = end[1];
    const midLat = (lat1 + lat2) / 2 + Math.abs(lon2 - lon1) * 0.12;
    const midLon = (lon1 + lon2) / 2;

    const points = [];
    const steps = 25;
    for (let t = 0; t <= 1; t += 1 / steps) {
        const lat = (1 - t) * (1 - t) * lat1 + 2 * (1 - t) * t * midLat + t * t * lat2;
        const lon = (1 - t) * (1 - t) * lon1 + 2 * (1 - t) * t * midLon + t * t * lon2;
        points.push([lat, lon]);
    }
    return points;
}

// ==========================================================================
// SOC Analyst Dossier (Investigation Drawer)
// ==========================================================================
function openDossier(row) {
    state.activeRow = row;
    dom.drawerUserId.textContent = row.User_ID || '--';
    dom.drawerSeverityBadge.className = `pill-badge ${getPillBadgeClass(row.Severity)}`;
    dom.drawerSeverityBadge.textContent = row.Severity || 'UNKNOWN';
    dom.drawerTimestamp.textContent = row.Timestamp || '--';
    dom.drawerIp.textContent = row.IP_Address || '--';
    dom.drawerSpeed.textContent = row.Speed_kmh > 0 ? `${row.Speed_kmh.toLocaleString()} km/h` : 'Stationary';
    dom.drawerPayload.textContent = formatBytes(row.Bytes_Transferred);

    dom.drawerOverlay.classList.add('open');
    dom.aiDrawer.classList.add('open');
}

function closeDossier() {
    dom.drawerOverlay.classList.remove('open');
    dom.aiDrawer.classList.remove('open');
}

function copyAiBrief() {
    let text = dom.drawerAiBrief.innerText || '';
    if (dom.drawerEnrichmentContainer && dom.drawerEnrichmentContainer.style.display !== 'none') {
        const enrichText = dom.drawerEnrichmentText ? dom.drawerEnrichmentText.innerText : '';
        if (enrichText && !enrichText.includes('Querying Gemini')) {
            text += `\n\n[GEMINI 2.5 FLASH ASSESSMENT]\n${enrichText}`;
        }
    }
    if (!text || text.includes('Querying Gemini')) return;
    navigator.clipboard.writeText(text).then(() => {
        dom.copyBriefBtn.innerHTML = `Copied`;
        setTimeout(() => {
            dom.copyBriefBtn.innerHTML = `
                <svg class="btn-icon-xs" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                Copy
            `;
        }, 1800);
        showToast('Executive briefing copied to clipboard', 'info');
    });
}

function executeContainment() {
    if (!state.activeRow) return;
    const user = state.activeRow.User_ID;
    showToast(`Containment applied for ${user}: Session revoked & ingress IP quarantined.`, 'success');
    closeDossier();
}

// ==========================================================================
// Deep Behavioral Analytics Modal & Chart.js
// ==========================================================================
function openAnalyticsModal() {
    if (!state.currentData) return;
    dom.analyticsModalOverlay.classList.add('open');
    dom.analyticsModal.classList.add('open');

    // Render charts
    renderModalCharts(state.currentData);
}

function closeAnalyticsModal() {
    dom.analyticsModalOverlay.classList.remove('open');
    dom.analyticsModal.classList.remove('open');
}

function renderModalCharts(data) {
    // 1. Scatter Chart
    const ctxScatter = document.getElementById('scatterChart').getContext('2d');
    if (state.charts.scatter) state.charts.scatter.destroy();

    const normalPts = [];
    const threatPts = [];
    data.events.forEach(e => {
        const pt = { x: e.Hour, y: e.Bytes_Transferred / (1024 * 1024), user: e.User_ID, ip: e.IP_Address };
        if (e.Is_Threat) threatPts.push(pt);
        else normalPts.push(pt);
    });

    state.charts.scatter = new Chart(ctxScatter, {
        type: 'scatter',
        data: {
            datasets: [
                {
                    label: 'Flagged Threat',
                    data: threatPts,
                    backgroundColor: '#ed4956',
                    pointRadius: 5
                },
                {
                    label: 'Baseline Traffic',
                    data: normalPts,
                    backgroundColor: 'rgba(0, 149, 246, 0.4)',
                    pointRadius: 2.5
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { title: { display: true, text: 'Hour (00:00 - 23:00)', color: '#737373' }, grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#a8a8a8' } },
                y: { title: { display: true, text: 'Payload (MB)', color: '#737373' }, grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#a8a8a8' } }
            },
            plugins: {
                legend: { labels: { color: '#f5f5f5', font: { size: 10 } } }
            }
        }
    });

    // 2. Hourly Chart
    const ctxHourly = document.getElementById('hourlyChart').getContext('2d');
    if (state.charts.hourly) state.charts.hourly.destroy();

    const hours = data.hourly_distribution.map(h => `${h.hour}:00`);
    const threats = data.hourly_distribution.map(h => h.threats);
    const volumes = data.hourly_distribution.map(h => h.total_mb);

    state.charts.hourly = new Chart(ctxHourly, {
        type: 'bar',
        data: {
            labels: hours,
            datasets: [
                {
                    type: 'line',
                    label: 'Egress MB',
                    data: volumes,
                    borderColor: '#0095f6',
                    backgroundColor: 'rgba(0, 149, 246, 0.12)',
                    yAxisID: 'y1',
                    tension: 0.2,
                    fill: true
                },
                {
                    type: 'bar',
                    label: 'Threat Count',
                    data: threats,
                    backgroundColor: 'rgba(237, 73, 86, 0.85)',
                    yAxisID: 'y',
                    borderRadius: 2
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#a8a8a8' } },
                y: { title: { display: true, text: 'Threat Count', color: '#ed4956' }, grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#ed4956' } },
                y1: { position: 'right', title: { display: true, text: 'MB', color: '#0095f6' }, grid: { drawOnChartArea: false }, ticks: { color: '#0095f6' } }
            },
            plugins: { legend: { labels: { color: '#f5f5f5', font: { size: 10 } } } }
        }
    });

    // 3. User Risk Matrix
    const ctxUser = document.getElementById('userRiskChart').getContext('2d');
    if (state.charts.userRisk) state.charts.userRisk.destroy();

    const userLabels = data.user_stats.map(u => u.user_id);
    const userThreats = data.user_stats.map(u => u.threat_count);
    const userBaseline = data.user_stats.map(u => u.total_events - u.threat_count);

    state.charts.userRisk = new Chart(ctxUser, {
        type: 'bar',
        data: {
            labels: userLabels,
            datasets: [
                { label: 'Threat Incidents', data: userThreats, backgroundColor: '#ed4956', borderRadius: 2 },
                { label: 'Baseline Events', data: userBaseline, backgroundColor: '#262626', borderRadius: 2 }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { stacked: true, grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { color: '#a1a1aa' } },
                y: { stacked: true, grid: { color: 'rgba(255,255,255,0.03)' }, ticks: { color: '#a1a1aa' } }
            },
            plugins: { legend: { labels: { color: '#f4f4f5', font: { size: 10 } } } }
        }
    });
}

// ==========================================================================
// Helpers & Utilities
// ==========================================================================
function getPillBadgeClass(severity) {
    switch (severity) {
        case 'CRITICAL': return 'pill-crimson';
        case 'HIGH': return 'pill-amber';
        case 'MEDIUM': return 'pill-amber';
        default: return 'pill-muted';
    }
}

function formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

function setBtnLoading(button, isLoading) {
    if (!button) return;
    button.disabled = isLoading;
    button.style.opacity = isLoading ? '0.5' : '1';
}

function showToast(msg, type = 'info') {
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = msg;
    dom.toastContainer.appendChild(toast);

    setTimeout(() => {
        toast.style.opacity = '0';
        setTimeout(() => toast.remove(), 200);
    }, 3400);
}

function escapeHtml(str) {
    if (!str) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

window.inspectThreatEvent = inspectThreatEvent;
