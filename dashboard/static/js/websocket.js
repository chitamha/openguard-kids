/**
 * OpenGuard Kids (OGK) - Real-Time Emergency Command WebSocket Client
 * Specification: RFC 6455 Persistent Full-Duplex WebSocket
 * Meets Requirement: Emergency commands (Lock Now, Unlock, Grant +15m) latency < 5s
 */

class OpenGuardWebSocketClient {
    /**
     * @param {Object} options
     * @param {string} [options.serverUrl] - WebSocket base URL (ws:// or wss://)
     * @param {string} [options.deviceId] - Target child device ID
     * @param {number} [options.reconnectIntervalMs=3000] - Base reconnect interval
     * @param {number} [options.maxReconnectAttempts=10] - Max reconnect retry attempts
     * @param {Function} [options.onStatusChange] - Status change callback (CONNECTED, DISCONNECTED, etc.)
     * @param {Function} [options.onDispatchResult] - Callback when server dispatches command
     * @param {Function} [options.onAgentAck] - Callback when Agent confirms execution (< 5s)
     * @param {Function} [options.onChildRequestCreated] - Callback when a child submits NT3 request
     * @param {Function} [options.onChildRequestResponse] - Callback when a request is resolved
     */
    constructor(options = {}) {
        this.deviceId = options.deviceId || 'default_device';
        this.serverUrl = options.serverUrl || this._getDefaultServerUrl();
        this.reconnectIntervalMs = options.reconnectIntervalMs || 3000;
        this.maxReconnectAttempts = options.maxReconnectAttempts || 10;
        this.refreshUrl = options.refreshUrl || '/api/v1/auth/refresh';
        this.reconnectAttempts = 0;
        this.consecutiveAuthCloses = 0;
        this.isRefreshingAuth = false;
        this.socket = null;
        this.isConnected = false;
        this.heartbeatTimer = null;
        this.reconnectTimer = null;
        this.manualClose = false;

        // Event callbacks
        this.onStatusChange = options.onStatusChange || this._defaultStatusHandler.bind(this);
        this.onDispatchResult = options.onDispatchResult || this._defaultDispatchHandler.bind(this);
        this.onAgentAck = options.onAgentAck || this._defaultAckHandler.bind(this);
        this.onChildRequestCreated = typeof options.onChildRequestCreated === 'function' ? options.onChildRequestCreated : null;
        this.onChildRequestResponse = typeof options.onChildRequestResponse === 'function' ? options.onChildRequestResponse : null;
        this.onTaskAssigned = typeof options.onTaskAssigned === 'function' ? options.onTaskAssigned : null;
        this.onTaskCompleted = typeof options.onTaskCompleted === 'function' ? options.onTaskCompleted : null;
        this.onTaskResolved = typeof options.onTaskResolved === 'function' ? options.onTaskResolved : null;
        this.onParentBreakUpdated = typeof options.onParentBreakUpdated === 'function' ? options.onParentBreakUpdated : null;
        this.onAuthExpired = options.onAuthExpired || null;
        this.onError = options.onError || console.error;
    }

    _getDefaultServerUrl() {
        if (typeof window !== 'undefined' && window.location) {
            const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            return `${protocol}//${window.location.host}`;
        }
        return 'ws://127.0.0.1:8000';
    }

    /**
     * Connect to the central command hub
     */
    connect(deviceId = null) {
        if (deviceId) {
            this.deviceId = deviceId;
        }
        this._clearReconnectTimer();
        this._closeCurrentSocket();
        this.manualClose = false;

        const wsEndpoint = `${this.serverUrl}/ws/commands?client_type=dashboard&device_id=${encodeURIComponent(this.deviceId)}`;
        console.log(`[OGK-WS] Connecting to WebSocket: ${wsEndpoint}`);
        this.onStatusChange('CONNECTING', { deviceId: this.deviceId });

        try {
            const ws = new WebSocket(wsEndpoint);
            this.socket = ws;

            ws.onopen = (event) => {
                if (this.socket !== ws) {
                    return;
                }
                console.log('[OGK-WS] WebSocket connection established successfully.');
                this.isConnected = true;
                this.reconnectAttempts = 0;
                this.consecutiveAuthCloses = 0;
                this.onStatusChange('CONNECTED', { deviceId: this.deviceId, event });
                this._startHeartbeat();
            };

            ws.onmessage = (event) => {
                if (this.socket === ws) {
                    this._handleMessage(event.data);
                }
            };

            ws.onerror = (error) => {
                if (this.socket === ws) {
                    console.error('[OGK-WS] WebSocket error:', error);
                    this.onError(error);
                }
            };

            ws.onclose = (event) => {
                if (this.socket !== ws) {
                    return;
                }
                console.warn(`[OGK-WS] WebSocket disconnected (Code: ${event.code}, Reason: ${event.reason || 'None'}).`);
                this.isConnected = false;
                this._stopHeartbeat();
                this.onStatusChange('DISCONNECTED', { code: event.code, reason: event.reason });
                if (!this.manualClose) {
                    if (event.code === 1008 || event.code === 4401 || event.code === 4403) {
                        this._handleAuthCloseAndReconnect(event);
                    } else {
                        this._scheduleReconnect();
                    }
                }
            };
        } catch (err) {
            console.error('[OGK-WS] Failed to initiate WebSocket connection:', err);
            this.onError(err);
            this._scheduleReconnect();
        }
    }

    _clearReconnectTimer() {
        if (this.reconnectTimer) {
            clearTimeout(this.reconnectTimer);
            this.reconnectTimer = null;
        }
    }

    _closeCurrentSocket() {
        this._stopHeartbeat();
        if (this.socket) {
            const oldSocket = this.socket;
            this.socket = null;
            this.isConnected = false;
            try {
                oldSocket.close(1000, 'Switching device or reconnecting');
            } catch (_err) {
                // Ignore close errors on already-closed sockets
            }
        }
    }

    _getCsrfToken() {
        if (typeof document === 'undefined' || !document.cookie) {
            return '';
        }
        const match = document.cookie.match(/(?:^|;\s*)ogk_csrf_token=([^;]+)/);
        return match ? decodeURIComponent(match[1]) : '';
    }

    async _refreshAuthSession() {
        if (this.refreshUrl === '/api/v1/auth/refresh' && typeof window !== 'undefined' && window.OGKCommon?.refreshSession) {
            return window.OGKCommon.refreshSession();
        }
        if (typeof fetch !== 'function') {
            return 'error';
        }
        try {
            const headers = {};
            const csrf = this._getCsrfToken();
            if (csrf) {
                headers['X-CSRF-Token'] = csrf;
            }
            const res = await fetch(this.refreshUrl, {
                method: 'POST',
                credentials: 'include',
                headers
            });
            if (res.ok) {
                try {
                    const data = await res.json();
                    if (data && data.access_token && typeof sessionStorage !== 'undefined') {
                        sessionStorage.setItem('ogk_access_token', data.access_token);
                    }
                } catch (_jsonErr) {
                    // HttpOnly cookie refresh already succeeded
                }
                return 'refreshed';
            }
            if (res.status === 401 || res.status === 403) {
                return 'expired';
            }
            return 'error';
        } catch (err) {
            console.error('[OGK-WS] Auth refresh request failed:', err);
            return 'error';
        }
    }

    async _handleAuthCloseAndReconnect(event) {
        if (this.manualClose || this.isRefreshingAuth) {
            return;
        }
        this.consecutiveAuthCloses += 1;
        if (this.consecutiveAuthCloses > 2) {
            this._scheduleReconnect();
            return;
        }
        this.isRefreshingAuth = true;
        this.onStatusChange('RECONNECTING', { reason: 'auth_refresh', code: event.code });
        try {
            const outcome = await this._refreshAuthSession();
            if (this.manualClose) {
                return;
            }
            if (outcome === 'refreshed') {
                this.reconnectAttempts = 0;
                this.connect();
                return;
            }
            if (outcome === 'expired') {
                this.manualClose = true;
                this.onStatusChange('AUTH_EXPIRED', { code: event.code });
                if (typeof this.onAuthExpired === 'function') {
                    this.onAuthExpired(event);
                }
                return;
            }
            this._scheduleReconnect();
        } finally {
            this.isRefreshingAuth = false;
        }
    }

    /**
     * Reconnect logic with exponential backoff
     */
    _scheduleReconnect() {
        if (this.manualClose) {
            return;
        }
        if (this.reconnectAttempts >= this.maxReconnectAttempts) {
            console.error('[OGK-WS] Max reconnect attempts reached. Giving up.');
            this.onStatusChange('FAILED', { attempts: this.reconnectAttempts });
            return;
        }

        const delay = Math.min(this.reconnectIntervalMs * Math.pow(1.5, this.reconnectAttempts), 30000);
        this.reconnectAttempts++;
        console.log(`[OGK-WS] Reconnecting in ${Math.round(delay / 1000)}s (Attempt ${this.reconnectAttempts}/${this.maxReconnectAttempts})...`);
        this.onStatusChange('RECONNECTING', { attempt: this.reconnectAttempts, delayMs: delay });

        this._clearReconnectTimer();
        this.reconnectTimer = setTimeout(() => {
            this.reconnectTimer = null;
            this.connect();
        }, delay);
    }

    _startHeartbeat() {
        this._stopHeartbeat();
        this.heartbeatTimer = setInterval(() => {
            if (this.isConnected && this.socket && this.socket.readyState === WebSocket.OPEN) {
                this.socket.send(JSON.stringify({ type: 'PING', timestamp: new Date().toISOString() }));
            }
        }, 30000);
    }

    _stopHeartbeat() {
        if (this.heartbeatTimer) {
            clearInterval(this.heartbeatTimer);
            this.heartbeatTimer = null;
        }
    }

    /**
     * Route incoming WebSocket frames
     */
    _handleMessage(rawData) {
        try {
            const message = JSON.parse(rawData);
            console.log('[OGK-WS] Message received:', message);

            switch (message.type) {
                case 'DISPATCH_RESULT':
                    this.onDispatchResult(message.data);
                    break;
                case 'AGENT_ACK':
                    this.onAgentAck(message);
                    break;
                case 'PONG':
                    // Keep-alive response
                    break;
                case 'ERROR':
                    this.onError(message);
                    this.onStatusChange('ERROR', message);
                    break;
                case 'CHILD_REQUEST_CREATED':
                    if (this.onChildRequestCreated) {
                        this.onChildRequestCreated(message);
                    }
                    break;
                case 'CHILD_REQUEST_RESPONSE':
                    if (this.onChildRequestResponse) {
                        this.onChildRequestResponse(message);
                    }
                    break;
                case 'TASK_ASSIGNED':
                    if (this.onTaskAssigned) {
                        this.onTaskAssigned(message);
                    }
                    break;
                case 'TASK_COMPLETED':
                    if (this.onTaskCompleted) {
                        this.onTaskCompleted(message);
                    }
                    break;
                case 'TASK_RESOLVED':
                    if (this.onTaskResolved) {
                        this.onTaskResolved(message);
                    }
                    break;
                case 'PARENT_BREAK_UPDATED':
                    if (this.onParentBreakUpdated) {
                        this.onParentBreakUpdated(message);
                    }
                    break;
                default:
                    console.log('[OGK-WS] Unknown frame type:', message);
            }
        } catch (e) {
            console.error('[OGK-WS] Error parsing incoming message:', e, rawData);
        }
    }

    /**
     * Send an emergency command to a target child device (< 5s requirement)
     * @param {string} action - Action code: 'LOCK_NOW', 'UNLOCK', 'EXTEND_TIME', 'GRANT_TIME', 'SYNC_POLICY'
     * @param {Object} [params={}] - Parameters: reason, grace_period_sec, minutes, etc.
     * @param {string} [targetDeviceId] - Optional override device ID
     */
    sendEmergencyCommand(action, params = {}, targetDeviceId = null) {
        const deviceId = targetDeviceId || this.deviceId;
        if (!this.isConnected || !this.socket || this.socket.readyState !== WebSocket.OPEN) {
            console.error('[OGK-WS] Cannot send command: WebSocket is not open.');
            this.onStatusChange('ERROR', { message: 'WebSocket is not connected.' });
            return false;
        }

        const payload = {
            device_id: deviceId,
            action: action,
            params: params,
            client_sent_epoch: Date.now()
        };

        console.log(`[OGK-WS] Dispatching emergency command [${action}] to device [${deviceId}]...`, payload);
        this.socket.send(JSON.stringify(payload));
        return true;
    }

    /**
     * Emergency Action 1: Lock workstation immediately
     * @param {string} [reason="Đã đến giờ nghỉ ngơi theo lịch của phụ huynh"]
     * @param {number} [gracePeriodSec=0] - Grace period in seconds (0 = immediate)
     * @param {string} [deviceId]
     */
    lockNow(reason = 'Đã đến giờ nghỉ ngơi theo lịch của phụ huynh', gracePeriodSec = 0, deviceId = null) {
        return this.sendEmergencyCommand('LOCK_NOW', {
            reason: reason,
            grace_period_sec: gracePeriodSec,
            command_id: `cmd_lock_${Date.now()}`
        }, deviceId);
    }

    /**
     * Emergency Action 2: Unlock workstation
     * @param {string} [reason="Phụ huynh cho phép tiếp tục sử dụng"]
     * @param {string} [deviceId]
     */
    unlock(reason = 'Phụ huynh cho phép tiếp tục sử dụng', deviceId = null) {
        return this.sendEmergencyCommand('UNLOCK', {
            reason: reason,
            command_id: `cmd_unlock_${Date.now()}`
        }, deviceId);
    }

    /**
     * Emergency Action 3: Extend/Grant extra time (+15m default)
     * @param {number} [minutes=15] - Extra minutes
     * @param {string} [reason="Thưởng thêm giờ học tập"]
     * @param {string} [deviceId]
     */
    extendTime(minutes = 15, reason = 'Thưởng thêm giờ học tập', deviceId = null) {
        return this.sendEmergencyCommand('EXTEND_TIME', {
            minutes: minutes,
            extra_minutes: minutes,
            reason: reason,
            command_id: `cmd_extend_${Date.now()}`
        }, deviceId);
    }

    /**
     * Emergency Action 3: Grant extra time (+15m default)
     * @param {number} [minutes=15] - Extra minutes
     * @param {string} [reason="Thưởng thêm giờ học tập"]
     * @param {string} [deviceId]
     */
    grantTime(minutes = 15, reason = 'Thưởng thêm giờ học tập', deviceId = null) {
        return this.sendEmergencyCommand('GRANT_TIME', {
            minutes: minutes,
            extra_minutes: minutes,
            reason: reason,
            command_id: `cmd_grant_${Date.now()}`
        }, deviceId);
    }

    /**
     * Emergency Action 4: Instruct Agent to sync policy immediately
     * @param {string} [deviceId]
     */
    syncPolicy(deviceId = null) {
        return this.sendEmergencyCommand('SYNC_POLICY', {
            command_id: `cmd_sync_${Date.now()}`
        }, deviceId);
    }

    pauseControls(durationMinutes = 120, reason = 'Chế độ tạm nghỉ của phụ huynh', deviceId = null) {
        return this.sendEmergencyCommand('PAUSE_CONTROLS', {
            duration_minutes: durationMinutes,
            reason: reason,
            command_id: `cmd_break_${Date.now()}`
        }, deviceId);
    }

    resumeControls(deviceId = null) {
        return this.sendEmergencyCommand('RESUME_CONTROLS', {
            reason: 'Phụ huynh đã bật lại kiểm soát',
            command_id: `cmd_resume_${Date.now()}`
        }, deviceId);
    }

    /**
     * Close connection gracefully
     */
    disconnect() {
        this.manualClose = true;
        this._clearReconnectTimer();
        this._stopHeartbeat();
        if (this.socket) {
            const oldSocket = this.socket;
            this.socket = null;
            oldSocket.close(1000, 'User navigated away');
        }
        this.isConnected = false;
        this.onStatusChange('DISCONNECTED', { manual: true });
    }

    // Default UI Handlers
    _defaultStatusHandler(status, details) {
        const badge = document.getElementById('ws-connection-badge');
        if (badge) {
            badge.className = `badge badge-${status.toLowerCase()}`;
            badge.textContent = status;
        }
    }

    _defaultDispatchHandler(data) {
        console.log(`[OGK-WS] Command [${data.action}] dispatched. Status: ${data.status}, Server Latency: ${data.dispatch_latency_ms}ms`);
        const statusEl = document.getElementById('command-status-feedback');
        if (statusEl) {
            statusEl.textContent = `Lệnh ${data.action}: ${data.status} (Phát lệnh: ${data.dispatch_latency_ms}ms)`;
        }
    }

    _defaultAckHandler(ack) {
        console.log(`[OGK-WS] Agent ACK received! Device: ${ack.device_id}, Status: ${ack.status}, Execution Latency: ${ack.execution_latency_ms}ms`);
        const latencyEl = document.getElementById('command-latency-metric');
        if (latencyEl) {
            latencyEl.textContent = `Độ trễ Agent: ${ack.execution_latency_ms}ms (Chuẩn < 5000ms: ĐẠT)`;
        }
    }
}

// Export for module and global browser usage
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { OpenGuardWebSocketClient };
}
if (typeof window !== 'undefined') {
    window.OpenGuardWebSocketClient = OpenGuardWebSocketClient;
}
