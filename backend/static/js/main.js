// Modal Logic
const MODAL_NO_ESCAPE = ['pwd-modal'];   // 首登强制改密：不允许 Esc / 点遮罩关闭，避免绕过强制流程
const modalFocusStack = [];              // 记录打开前的焦点元素，关闭时归还

function openModal(id) {
    const el = document.getElementById(id);
    if (!el) return;
    if (!el.classList.contains('active')) {
        modalFocusStack.push({ id: id, el: document.activeElement });
    }
    el.classList.add('active');
    // 打开导入弹窗时初始化 ss 密码框显隐联动与分组 datalist
    if (id === 'import-modal') {
        toggleImportPassField();
        updateGroupFilterOptions();
    }
    if (id === 'edit-modal') toggleEditEntryPassField();
    // 仅在用户尚未改变焦点时自动聚焦，避免延迟回调抢走正在输入的控件。
    const focusBeforeAutoFocus = document.activeElement;
    const first = el.querySelector('input:not([type="hidden"]):not([disabled]), textarea:not([disabled]), select:not([disabled])');
    if (first) {
        setTimeout(() => {
            if (!el.classList.contains('active') || document.activeElement !== focusBeforeAutoFocus) return;
            try {
                first.focus();
                if (first.select && (first.tagName === 'INPUT' || first.tagName === 'TEXTAREA')) first.select();
            } catch (e) { /* 忽略不可聚焦元素 */ }
        }, 30);
    }
}

/** 弹窗是否正在提交中（内部按钮带 data-submitting 标记） */
function isModalBusy(id) {
    const el = document.getElementById(id);
    return !!(el && el.querySelector('[data-submitting="1"]'));
}

/** closeModal(id, force)：force=true 供提交成功后由代码主动关闭，绕过"提交中不许用户关掉"的保护 */
function closeModal(id, force) {
    const el = document.getElementById(id);
    if (!el) return;
    // 请求进行中时忽略用户触发的关闭（Esc / 点遮罩 / ✕），避免结果落在已销毁的弹窗上
    if (!force && isModalBusy(id)) return;
    el.classList.remove('active');
    // 焦点归还给触发按钮（弹窗已滚走/被重渲染则安全跳过）
    for (let i = modalFocusStack.length - 1; i >= 0; i--) {
        if (modalFocusStack[i].id !== id) continue;
        const prev = modalFocusStack[i].el;
        modalFocusStack.splice(i, 1);
        if (prev && typeof prev.focus === 'function' && document.contains(prev)) {
            try { prev.focus(); } catch (e) { /* 忽略 */ }
        }
        break;
    }
}

// Esc 关闭最上层模态框（强制流程除外）
document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape' && e.key !== 'Esc') return;
    const overlays = Array.prototype.slice.call(document.querySelectorAll('.modal-overlay.active'));
    if (overlays.length === 0) return;
    const top = overlays[overlays.length - 1];
    if (MODAL_NO_ESCAPE.includes(top.id) || isModalBusy(top.id)) return;
    e.preventDefault();
    closeModal(top.id);
});

// ---- 移动端侧栏抽屉 ----
function toggleSidebar() {
    const sidebar = document.querySelector('.sidebar');
    if (!sidebar) return;
    const open = !sidebar.classList.contains('open');
    sidebar.classList.toggle('open', open);
    document.body.classList.toggle('sidebar-open', open);
}

function closeSidebar() {
    const sidebar = document.querySelector('.sidebar');
    if (sidebar) sidebar.classList.remove('open');
    document.body.classList.remove('sidebar-open');
}

// 视口回到桌面宽度时清掉抽屉状态（避免 body 残留 sidebar-open 挡住点击）
window.addEventListener('resize', function () {
    if (window.innerWidth > 767) closeSidebar();
});

// 点击遮罩层空白处关闭（点内容区不关闭；用 mousedown 避免拖选误关）
document.addEventListener('mousedown', function (e) {
    const t = e.target;
    if (!t || !t.classList || !t.classList.contains('modal-overlay') || !t.classList.contains('active')) return;
    if (MODAL_NO_ESCAPE.includes(t.id)) return;
    closeModal(t.id);
});

// --- i18n Engine ---
const I18N_DICT = {
    "Dashboard": "仪表盘",
    "Proxy Nodes": "节点列表",
    "Batch Import": "批量导入",
    "Subscriptions": "订阅管理",
    "Domain Relay": "域名解析轮询入口",
    "Config Preview": "配置预览",
    "Export Nodes": "导出节点",
    "Traffic Stats": "流量统计",
    "System Logs": "实时系统日志",
    "Settings": "系统设置",
    "System Operational": "系统运行正常",
    "UPTIME:": "运行时间:",
    "LOGIN / AUTH": "系统访问需身份验证",
    "LOGOUT": "↪ 退出登录",
    "AUTHENTICATING...": "验证中...",
    "ACCESS GRANTED": "验证成功",
    "INITIALIZE LINK": "登 录",
    "USERNAME": "用户名",
    "PASSWORD": "密码",
    "SECURE PROXY MANAGER": "节点管理系统",
    "AURA SYSTEM": "Aura - 节点管理系统",
    "Traffic Overview": "流量概览",
    "REAL-TIME DATA STREAM MONITORING": "中转引擎实时流量感知中",
    "Node Matrix": "节点在线矩阵",
    "PROXY INFRASTRUCTURE MANAGEMENT": "节点管理系统",
    "Sync Sources": "订阅管理",
    "EXTERNAL SUBSCRIPTION MANAGEMENT": "订阅管理",
    "Domain Load Balancer Entries": "多域名解析轮询中转入口",
    "MULTI-DOMAIN LOAD BALANCER & ROUTING": "多域名解析轮询中转入口",
    "Generated Sing-Box Config": "生成完整的配置文件 (config.json)",
    "SING-BOX CONFIGURATION (CONFIG.JSON)": "生成完整的配置文件 (config.json)",
    "EXPORT FORMATTED NODE LINKS": "导出格式化节点链接",
    "Per-Node Traffic Consumption": "全节点流量监控与重置",
    "NODE TRAFFIC CONSUMPTION & RESET": "全节点流量监控与重置",
    "System Dispatch Logs": "系统运行与端口调度日志",
    "REAL-TIME ENGINE & SCHEDULER LOGS": "系统运行与端口调度日志",
    "Core Settings": "系统设置",
    "SYSTEM & RELAY PARAMETERS": "端口冲突防范与网络参数",
    "IMPORT EXTERNAL NODES & SUBSCRIPTIONS": "批量导入外部节点",
    "INBOUND PORTS:": "入站监听:",
    "TOTAL NODES:": "出站节点:",
    "PROXY POOL:": "代理池:",
    "NORMAL NODES:": "普通:", "PREMIUM NODES:": "优质:",
    "ONLINE NODES:": "在线节点:",
    "AVG LATENCY:": "平均延迟:",
    "TOTAL TRAFFIC:": "总流量:",
    "Downlink Volume": "实时下行速率 (DOWN)",
    "Realtime Downward Throughput": "实时下行速率 (DOWN)",
    "Uplink Volume": "实时上行速率 (UP)",
    "Realtime Upward Throughput": "实时上行速率 (UP)",
    "Active Conns": "活跃连接",
    "Established Outbound Sessions": "已建立的出站会话",
    "Relay Exit Status": "端口轮询出口状态",
    "Socks5 Load Balancing Engine": "Socks5 负载均衡中转",
    "Avg Speed": "平均速率",
    "Peak Speed": "峰值速率",
    "Total Throughput": "当前总速率",
    "Cumulative Traffic": "累计节点流量",
    "Node Status Matrix & Ratio": "节点在线矩阵",
    "ONLINE RATE": "在线率",
    "[ Realtime Ink Wave Chart Area ]": "📈 实时流量曲线",
    "ONLINE 0 / TOTAL 0": "在线 0 / 总数 0",
    "Group:": "分组筛选:",
    "ALL GROUPS": "全部分组",
    "Rename": "重命名",
    "Convert Entry": "↔ 转换入口协议",
    "Reassign Ports": "重新编排端口",
    "Export Selected": "导出选中节点",
    "Enable Selected": "启用选中",
    "Enable All": "全部启用",
    "Disable Selected": "全选停用",
    "Delete Selected": "批量删除",
    "Probe All": "批量探活",
    "Import Nodes": "导入新节点",
    "Search Node / IP / Port...": "搜索节点名称/IP/端口...",
    "Status": "状态",
    "Port": "端口",
    "Group": "分组",
    "Protocol": "协议",
    "Entry": "入口",
    "Identity (Name)": "节点备注",
    "IP Quality": "IP 质量",
    "Latency": "延迟",
    "Traffic": "流量",
    "Actions": "操作",
    "Online": "在线",
    "Offline": "离线",
    "PING": "测活",
    "EDIT": "编辑",
    "DISABLE": "停用",
    "ENABLE": "启用",
    "DROP": "删除",
    "EXPORT": "导出",
    "RESET": "重置",
    "SYNC": "刷新",
    "Subscription URL": "订阅链接（URL）",
    "Sub Name (Optional)": "订阅名称(可选)",
    "ADD SUBSCRIPTION": "添加订阅",
    "ADD SOURCE": "添加订阅",
    "Batch Import External Node URIs": "批量导入外部节点",
    "Convert Entry Protocol": "批量转换入口协议",
    "Edit Node Parameters": "编辑节点",
    "Edit Subscription Parameters": "编辑订阅",
    "+ ADD RELAY DOMAIN": "＋ 添加轮询域名",
    "COPY JSON": "复制 JSON",
    "DOWNLOAD CONFIG.JSON": "下载 config.json",
    "Filter Group": "按分组导出:",
    "COPY ALL LINKS": "复制全部导出链接",
    "RESET ALL TRAFFIC": "清空所有节点流量",
    "CLEAR LOGS": "清空日志",
    "Current Password": "当前密码",
    "New Password": "新密码（至少 6 位）",
    "Confirm New Password": "确认新密码",
    "CHANGE PASSWORD": "修改密码",
    "APPLY CHANGES": "保存修改",
    "Authentication Required": "系统访问需身份验证",
    "CANCEL": "取消",
    "LOGIN": "登 录"
};

let currentLang = localStorage.getItem('aura_lang') || 'zh';

function saveOriginalTexts(node) {
    if (node.nodeType === 3) {
        let text = node.nodeValue.trim();
        if (text.length > 0 && !node.parentElement.hasAttribute('data-orig-text')) {
            node.parentElement.setAttribute('data-orig-text', text);
        }
    } else if (node.nodeType === 1) {
        if (node.tagName !== 'SCRIPT' && node.tagName !== 'STYLE' && node.tagName !== 'CANVAS') {
            if (node.hasAttribute('placeholder') && !node.hasAttribute('data-orig-placeholder')) {
                node.setAttribute('data-orig-placeholder', node.getAttribute('placeholder'));
            }
            if (node.hasAttribute('data-text') && !node.hasAttribute('data-orig-data-text')) {
                node.setAttribute('data-orig-data-text', node.getAttribute('data-text'));
            }
            if (node.childNodes) {
                for (let i = 0; i < node.childNodes.length; i++) {
                    saveOriginalTexts(node.childNodes[i]);
                }
            }
        }
    }
}

function applyTranslation(node) {
    if (node.nodeType === 1) {
        if (node.tagName !== 'SCRIPT' && node.tagName !== 'STYLE' && node.tagName !== 'CANVAS') {
            if (node.hasAttribute('data-orig-text')) {
                let orig = node.getAttribute('data-orig-text');
                if (I18N_DICT[orig]) {
                    for (let i = 0; i < node.childNodes.length; i++) {
                        if (node.childNodes[i].nodeType === 3 && node.childNodes[i].nodeValue.trim() !== '') {
                            node.childNodes[i].nodeValue = currentLang === 'zh' ? I18N_DICT[orig] : orig;
                            break;
                        }
                    }
                }
            }
            if (node.hasAttribute('data-orig-placeholder')) {
                let orig = node.getAttribute('data-orig-placeholder');
                if (I18N_DICT[orig]) {
                    node.setAttribute('placeholder', currentLang === 'zh' ? I18N_DICT[orig] : orig);
                }
            }
            if (node.hasAttribute('data-orig-data-text')) {
                let orig = node.getAttribute('data-orig-data-text');
                if (I18N_DICT[orig]) {
                    const newText = currentLang === 'zh' ? I18N_DICT[orig] : orig;
                    node.setAttribute('data-text', newText);
                    if (node.classList.contains('scramble-text')) {
                        new TextScramble(node).setText(newText);
                    }
                }
            }
            if (node.childNodes) {
                for (let i = 0; i < node.childNodes.length; i++) {
                    applyTranslation(node.childNodes[i]);
                }
            }
        }
    }
}

function setLanguage(lang) {
    currentLang = lang;
    localStorage.setItem('aura_lang', lang);
    const langIcon = document.getElementById('lang-icon');
    if (langIcon) langIcon.innerText = lang === 'zh' ? "AURA / EN" : "AURA / 中文";
    applyTranslation(document.body);
    // 页面标题随语言切换（title 无 data-orig，直接映射）
    const titleZh = I18N_DICT['AURA SYSTEM'] || 'Aura - 节点管理系统';
    document.title = lang === 'zh' ? titleZh : 'AURA SYSTEM';
}

const btnLang = document.getElementById('btn-lang');
if (btnLang) {
    btnLang.addEventListener('click', () => {
        setLanguage(currentLang === 'en' ? 'zh' : 'en');
    });
}

// Theme Toggle Logic
const btnTheme = document.getElementById('btn-theme');
const themeIcon = document.getElementById('theme-icon');
if (btnTheme) {
    btnTheme.addEventListener('click', () => {
        document.body.classList.toggle('light-mode');
        if (themeIcon) {
            themeIcon.innerText = document.body.classList.contains('light-mode') ? '☾ DARK MODE' : '☀ LIGHT MODE';
        }
        initCanvas();
    });
}

// Canvas Topology & Status Background Animation
const canvas = document.getElementById('bg-canvas');
const ctx = canvas ? canvas.getContext('2d') : null;
let width, height;
let hubs = [], canvasNodes = [], packets = [], bgLogs = [];

function initCanvas() {
    if (!canvas || !ctx) return;
    width = canvas.width = window.innerWidth;
    height = canvas.height = window.innerHeight;
    hubs = [
        { x: width * 0.35, y: height * 0.45, radius: 4 },
        { x: width * 0.65, y: height * 0.55, radius: 4 }
    ];
    canvasNodes = [];
    const numNodes = Math.floor((width * height) / 25000);
    for (let i = 0; i < numNodes; i++) {
        let statusRoll = Math.random();
        let status = 'online';
        if (statusRoll > 0.85) status = 'warning';
        if (statusRoll > 0.95) status = 'offline';
        canvasNodes.push({
            x: Math.random() * width,
            y: Math.random() * height,
            vx: (Math.random() - 0.5) * 0.15,
            vy: (Math.random() - 0.5) * 0.15,
            status: status,
            radius: Math.random() * 1.5 + 1.0,
            hubIndex: Math.floor(Math.random() * hubs.length),
            pulse: 0
        });
    }
    packets = [];
    bgLogs = [];
}

function getThemeColors() {
    const isLight = document.body.classList.contains('light-mode');
    return {
        line: isLight ? 'rgba(0,0,0,0.04)' : 'rgba(255,255,255,0.04)',
        hub: isLight ? 'rgba(139,105,20,0.8)' : 'rgba(200,184,154,0.8)',
        online: isLight ? '#4a7541' : '#a3b89a',
        warning: isLight ? '#b8860b' : '#c8b85a',
        offline: isLight ? '#a84242' : '#c89a9a',
        text: isLight ? 'rgba(0,0,0,0.3)' : 'rgba(255,255,255,0.2)'
    };
}

function drawCanvas() {
    if (!ctx) return;
    ctx.clearRect(0, 0, width, height);
    const isLight = document.body.classList.contains('light-mode');
    if (isLight) {
        const time = Date.now() * 0.001;
        const gridSize = 50;
        const offsetX = (time * 15) % gridSize;
        const offsetY = (time * 10) % gridSize;
        ctx.strokeStyle = 'rgba(0, 0, 0, 0.03)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        for (let x = offsetX; x < width; x += gridSize) {
            ctx.moveTo(x, 0); ctx.lineTo(x, height);
        }
        for (let y = offsetY; y < height; y += gridSize) {
            ctx.moveTo(0, y); ctx.lineTo(width, y);
        }
        ctx.stroke();

        canvasNodes.forEach((n, i) => {
            n.x += n.vx * 0.5;
            n.y += n.vy * 0.5;
            if (n.x < 0 || n.x > width) n.vx *= -1;
            if (n.y < 0 || n.y > height) n.vy *= -1;
            ctx.fillStyle = n.status === 'online' ? 'rgba(76, 175, 80, 0.6)' : 'rgba(0,0,0,0.1)';
            ctx.beginPath();
            ctx.arc(n.x, n.y, 2.5, 0, Math.PI * 2);
            ctx.fill();
            for (let j = i + 1; j < canvasNodes.length; j++) {
                const n2 = canvasNodes[j];
                const dx = n.x - n2.x;
                const dy = n.y - n2.y;
                const dist = Math.sqrt(dx * dx + dy * dy);
                if (dist < 150) {
                    ctx.beginPath();
                    ctx.strokeStyle = `rgba(0, 0, 0, ${0.08 * (1 - dist / 150)})`;
                    ctx.moveTo(n.x, n.y);
                    ctx.lineTo(n2.x, n2.y);
                    ctx.stroke();
                }
            }
        });
        requestAnimationFrame(drawCanvas);
        return;
    }

    const colors = getThemeColors();
    canvasNodes.forEach(n => {
        n.x += n.vx;
        n.y += n.vy;
        if (n.x < 0 || n.x > width) n.vx *= -1;
        if (n.y < 0 || n.y > height) n.vy *= -1;
        if (n.pulse > 0) n.pulse -= 0.03;
    });

    if (Math.random() < 0.15 && canvasNodes.length > 0) {
        const targetNode = canvasNodes[Math.floor(Math.random() * canvasNodes.length)];
        if (targetNode.status !== 'offline') {
            const hub = hubs[targetNode.hubIndex];
            packets.push({
                startX: hub.x, startY: hub.y,
                target: targetNode,
                progress: 0,
                speed: 0.015 + Math.random() * 0.02
            });
        }
    }

    ctx.lineWidth = 0.5;
    canvasNodes.forEach(n => {
        const hub = hubs[n.hubIndex];
        const dist = Math.hypot(n.x - hub.x, n.y - hub.y);
        if (dist < 500) {
            ctx.beginPath();
            ctx.strokeStyle = colors.line;
            ctx.moveTo(hub.x, hub.y);
            ctx.lineTo(n.x, n.y);
            ctx.stroke();
        }
    });

    hubs.forEach(h => {
        ctx.beginPath();
        ctx.arc(h.x, h.y, h.radius, 0, Math.PI * 2);
        ctx.fillStyle = colors.hub;
        ctx.fill();
        ctx.beginPath();
        ctx.arc(h.x, h.y, h.radius * 4 + Math.sin(Date.now() / 400) * 3, 0, Math.PI * 2);
        ctx.strokeStyle = colors.line;
        ctx.stroke();
    });

    canvasNodes.forEach(n => {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
        ctx.fillStyle = colors[n.status] || colors.online;
        ctx.fill();
        if (n.pulse > 0) {
            ctx.beginPath();
            ctx.arc(n.x, n.y, n.radius + n.pulse * 12, 0, Math.PI * 2);
            ctx.strokeStyle = `rgba(255,255,255,${n.pulse * 0.4})`;
            ctx.stroke();
        }
    });

    for (let i = packets.length - 1; i >= 0; i--) {
        let p = packets[i];
        p.progress += p.speed;
        if (p.progress >= 1) {
            p.target.pulse = 1;
            packets.splice(i, 1);
            continue;
        }
        const curX = p.startX + (p.target.x - p.startX) * p.progress;
        const curY = p.startY + (p.target.y - p.startY) * p.progress;
        ctx.beginPath();
        ctx.arc(curX, curY, 1.5, 0, Math.PI * 2);
        ctx.fillStyle = colors.hub;
        ctx.fill();
    }

    ctx.font = '10px "JetBrains Mono", monospace';
    ctx.fillStyle = colors.text;
    bgLogs.forEach((log, idx) => {
        ctx.globalAlpha = 1 - (idx * 0.15);
        ctx.fillText(log, 40, height - 40 - idx * 18);
    });
    ctx.globalAlpha = 1;
    requestAnimationFrame(drawCanvas);
}

window.addEventListener('resize', () => { initCanvas(); });
initCanvas();
drawCanvas();

// Text Scramble Class
class TextScramble {
    constructor(el) {
        this.el = el;
        this.chars = '!<>-_\\/[]{}—=+*^?#________';
        this.update = this.update.bind(this);
        this.originalHTML = el.innerHTML;
        this.originalText = el.getAttribute('data-text') || el.innerText;
    }
    setText(newText) {
        const oldText = this.originalText || '';
        const targetText = newText || '';
        const length = Math.max(oldText.length, targetText.length);
        const promise = new Promise((resolve) => this.resolve = resolve);
        this.queue = [];
        for (let i = 0; i < length; i++) {
            const from = oldText[i] || '';
            const to = targetText[i] || '';
            const start = Math.floor(Math.random() * 20);
            const end = start + Math.floor(Math.random() * 20);
            this.queue.push({ from, to, start, end, char: '' });
        }
        cancelAnimationFrame(this.frameRequest);
        this.frame = 0;
        this.update();
        return promise;
    }
    update() {
        let output = '';
        let complete = 0;
        for (let i = 0, n = this.queue.length; i < n; i++) {
            let { from, to, start, end, char } = this.queue[i];
            if (this.frame >= end) {
                complete++;
                output += to;
            } else if (this.frame >= start) {
                if (!char || Math.random() < 0.28) {
                    char = this.randomChar();
                    this.queue[i].char = char;
                }
                output += `<span style="color:var(--rock); opacity:0.7;">${char}</span>`;
            } else {
                output += from;
            }
        }
        this.el.innerHTML = output;
        if (complete === this.queue.length) {
            this.el.innerHTML = this.originalHTML;
            if (this.resolve) this.resolve();
        } else {
            this.frameRequest = requestAnimationFrame(this.update);
            this.frame++;
        }
    }
    randomChar() { return this.chars[Math.floor(Math.random() * this.chars.length)]; }
}

// Navigation Routing
document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', () => {
        closeSidebar();   // 移动端：点完导航自动收起抽屉
        if (item.classList.contains('active')) return;
        document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
        item.classList.add('active');

        const targetId = item.getAttribute('data-target');
        document.querySelectorAll('.page-container').forEach(p => p.classList.remove('active'));

        const targetPage = document.getElementById(targetId);
        if (targetPage) {
            targetPage.style.animation = 'none';
            targetPage.offsetHeight;
            targetPage.style.animation = null;
            targetPage.classList.add('active');

            targetPage.querySelectorAll('.scramble-text').forEach(el => {
                new TextScramble(el).setText(el.getAttribute('data-text'));
            });

            if (targetId === 'traffic') {
                renderTrafficChart();
            } else if (targetId === 'dashboard') {
                drawTrafficChart(true);   // 切回仪表盘立即补画曲线（跳过 2s 节流）
            } else if (targetId === 'config') {
                loadConfig();
            }
        }
    });
});

/* ==========================================================================
   BACKEND REST API & REAL-TIME STATE ENGINE INTEGRATION
   ========================================================================== */

const AUTH_TOKEN_KEY = 'sb_auth_token';
let authToken = localStorage.getItem(AUTH_TOKEN_KEY) || '';

let nodeState = [];
let selectedNodeIds = new Set();
const pendingProbeIds = new Set(); // 独立于 loadNodes 替换的节点对象
let bulkProbeRunning = false;
let settingsDirty = false;
let settingsRevision = 0;
let savedExportDomain = '';
let settingsSaveRevision = 0;
let subState = [];
let relayState = [];
let editingNodeId = null;
let editingSubId = null;
let sseSource = null;
let peakSpeedMbps = 0;
let uptimeTimer = null;

// Format Helpers
function formatBytes(bytes) {
    if (!bytes || isNaN(bytes) || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = Math.floor(Math.log(bytes) / Math.log(1024));
    if (i >= units.length) i = units.length - 1;
    return (bytes / Math.pow(1024, i)).toFixed(2) + ' ' + units[i];
}

/** HTML 转义（节点名/分组/订阅 URL 等外部可控数据渲染前必须调用） */
/** 按当前语言取 I18N 文案（缺翻译时回退原文） */
function L(key) {
    const t = I18N_DICT[key];
    return (t !== undefined && t !== '') ? t : key;
}

function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// 内联事件同时跨 HTML 属性与 JavaScript 两种语境，不能只转义 HTML。
function inlineJsArg(value) {
    return escapeHtml(JSON.stringify(String(value)));
}

function formatRate(bps) {
    if (!bps || isNaN(bps) || bps <= 0) return '0.00 MB/s';
    const mbps = bps / (1024 * 1024);
    return mbps.toFixed(2) + ' MB/s';
}

function formatUptime(seconds) {
    const hrs = Math.floor(seconds / 3600).toString().padStart(2, '0');
    const mins = Math.floor((seconds % 3600) / 60).toString().padStart(2, '0');
    const secs = Math.floor(seconds % 60).toString().padStart(2, '0');
    return `${hrs}:${mins}:${secs}`;
}

const SENSITIVE_KEY_JS = '(?:password[_-]?hash|password|passwd|pwd|pass|access[_-]?token|refresh[_-]?token|id[_-]?token|token[_-]?hash|token|client[_-]?secret|secret|api[_-]?key|apikey|authorization|auth[_-]?(?:pass|password|user|token|key)|authuser|authpass|ss[_-]?pass|sspass|mainauth(?:user|pass)|cookie|set-cookie|psk|private[_-]?key|uuid|sub[_-]?(?:url|token|link)|subscription(?:[_-]?(?:url|token|link))?|clash[_-]?secret|clashsecret)';
const REDACT_URL_RE = /\b((?:https?|wss?|socks5h?|socks4a?|https?-proxy|hysteria2?|hy2|tuic|trojan|vless|vmess|ssr?|wireguard|wg):\/\/)([^\s"'<>]+)/gi;
const REDACT_AUTH_HEADER_RE = /\b(Authorization|Proxy-Authorization)\s*:\s*(?:Bearer\s+|Basic\s+)?[^\s,;]+/gi;
const REDACT_COOKIE_HEADER_RE = /\b(Cookie|Set-Cookie)\s*:\s*[^\s,;]+(?:\s*;\s*[^\s,;]+)*/gi;
const REDACT_BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;
const REDACT_BASIC_RE = /\bBasic\s+[A-Za-z0-9+/=]{8,}/gi;
const REDACT_JSON_KV_RE = new RegExp('("(?:' + SENSITIVE_KEY_JS + ')"\\s*:\\s*)"(?:\\\\.|[^"\\\\])*"', 'gi');
const REDACT_QUOTED_KV_RE = new RegExp('("(?:' + SENSITIVE_KEY_JS + ')"\\s*[:=]\\s*)([^"{\\s,;}\\[\\]]+)', 'gi');
const REDACT_PLAIN_KV_RE = new RegExp('\\b(' + SENSITIVE_KEY_JS + ')\\s*([:=])\\s*(?:"(?:\\\\.|[^"\\\\])*"|\'[^\']*\'|[^\\s,;}\\[\\]]+)', 'gi');

function redactUri(scheme, raw) {
    if (!raw || raw.indexOf('[REDACTED]') !== -1) return scheme + raw;
    let rest = raw, suffix = '';
    while (rest && '.,;:!?)]}'.indexOf(rest[rest.length - 1]) !== -1) {
        suffix = rest[rest.length - 1] + suffix;
        rest = rest.slice(0, -1);
    }
    const lower = scheme.toLowerCase();
    const httpLike = ['http://', 'https://', 'ws://', 'wss://'].indexOf(lower) !== -1;
    const proxyLike = ['socks://', 'socks5://', 'socks5h://', 'socks4://', 'socks4a://', 'http-proxy://', 'https-proxy://'].indexOf(lower) !== -1;
    if (!httpLike && !proxyLike) return scheme + '[REDACTED]' + suffix;
    let cut = rest.length;
    for (const ch of ['/', '?', '#']) {
        const pos = rest.indexOf(ch);
        if (pos !== -1 && pos < cut) cut = pos;
    }
    let authority = rest.slice(0, cut);
    const tail = rest.slice(cut);
    const at = authority.lastIndexOf('@');
    if (at !== -1) authority = '***:***@' + authority.slice(at + 1);
    if (!tail) return scheme + authority + suffix;
    return scheme + authority + (httpLike ? '/[REDACTED]' : '[REDACTED]') + suffix;
}

/** 前端系统日志脱敏：保留时间/类型/状态码，隐藏密码、Token、Cookie 与订阅链接。 */
function redactSensitive(input) {
    let out = String(input == null ? '' : input);
    out = out.replace(REDACT_URL_RE, (match, scheme, rest) => rest.indexOf('[REDACTED]') !== -1 ? match : redactUri(scheme, rest));
    out = out.replace(REDACT_AUTH_HEADER_RE, (match, name) => name + ': [REDACTED]');
    out = out.replace(REDACT_COOKIE_HEADER_RE, (match, name) => name + ': [REDACTED]');
    out = out.replace(REDACT_BEARER_RE, 'Bearer [REDACTED]');
    out = out.replace(REDACT_BASIC_RE, 'Basic [REDACTED]');
    out = out.replace(REDACT_JSON_KV_RE, (match, prefix) => prefix + '"[REDACTED]"');
    out = out.replace(REDACT_QUOTED_KV_RE, (match, prefix) => prefix + '[REDACTED]');
    out = out.replace(REDACT_PLAIN_KV_RE, (match, key, sep) => key + sep + '[REDACTED]');
    return out;
}

function addLog(type, message) {
    const timestamp = new Date().toLocaleTimeString();
    const logLine = `[${timestamp}] [${type}] ${redactSensitive(message)}`;
    bgLogs.unshift(logLine);
    if (bgLogs.length > 50) bgLogs.pop();

    const terminalEl = document.getElementById('system-logs-container');
    if (terminalEl) {
        const item = document.createElement('div');
        item.style.marginBottom = '4px';
        item.style.color = type === 'ERROR' ? 'var(--danger)' : (type === 'SUCCESS' ? 'var(--success)' : 'var(--rock)');
        item.textContent = logLine;
        terminalEl.appendChild(item);
        while (terminalEl.children.length > 200) terminalEl.firstElementChild.remove();
        terminalEl.scrollTop = terminalEl.scrollHeight;
    }
}

/* ── 轻量 Toast 通知（替代生硬的 alert，非阻塞、自动消失）── */
function showToast(msg, type = 'info', duration = 3400) {
    let box = document.getElementById('aura-toast-box');
    if (!box) {
        box = document.createElement('div');
        box.id = 'aura-toast-box';
        document.body.appendChild(box);
    }
    const t = document.createElement('div');
    t.className = 'aura-toast ' + type;
    t.textContent = msg;
    box.appendChild(t);
    requestAnimationFrame(() => t.classList.add('show'));
    setTimeout(() => {
        t.classList.remove('show');
        setTimeout(() => t.remove(), 350);
    }, duration);
}

/* ── 自定义确认/输入模态（替代原生 confirm/prompt，风格对齐水墨黑金 modal）── */
function auraConfirm(message) {
    return new Promise(resolve => {
        _auraDialog({ title: '操作确认', message, input: null, okText: '确定', cancelText: '取消', resolve });
    });
}
function auraPrompt(message, defValue = '') {
    return new Promise(resolve => {
        _auraDialog({ title: '请输入', message, input: defValue, okText: '确定', cancelText: '取消', resolve });
    });
}
function _auraDialog(opts) {
    const previousFocus = document.activeElement;
    const dialogId = 'aura-dialog-' + (_auraDialog.sequence = (_auraDialog.sequence || 0) + 1);
    const ov = document.createElement('div');
    ov.className = 'modal-overlay';
    ov.innerHTML = `
      <div class="modal-content" role="dialog" aria-modal="true" aria-labelledby="${dialogId}-title" aria-describedby="${dialogId}-message" tabindex="-1" style="max-width: 430px;">
        <div class="modal-title" id="${dialogId}-title">${escapeHtml(opts.title)}</div>
        <div id="${dialogId}-message" style="font-size: 13px; line-height: 1.8; color: var(--fg); word-break: break-all;">${escapeHtml(opts.message)}</div>
        ${opts.input !== null ? `<input type="text" class="form-input" aria-label="${escapeHtml(opts.message)}" value="${escapeHtml(opts.input)}" style="width: 100%; margin-top: 18px; font-family: var(--font-mono);">` : ''}
        <div class="modal-actions">
          <button class="btn" data-act="cancel">${escapeHtml(opts.cancelText)}</button>
          <button class="btn btn-primary" data-act="ok">${escapeHtml(opts.okText)}</button>
        </div>
      </div>`;
    document.body.appendChild(ov);
    const inp = ov.querySelector('input');
    const cancelValue = opts.input !== null ? null : false;
    let settled = false;
    const done = val => {
        if (settled) return;
        settled = true;
        ov.classList.remove('active');
        ov.setAttribute('aria-hidden', 'true');
        if (previousFocus && previousFocus.isConnected) previousFocus.focus();
        setTimeout(() => ov.remove(), 300);
        opts.resolve(val);
    };
    const accept = () => done(opts.input !== null ? inp.value : true);
    ov.addEventListener('click', e => {
        if (e.target === ov) { done(cancelValue); return; }
        const button = e.target.closest('button[data-act]');
        if (!button) return;
        if (button.dataset.act === 'ok') accept();
        else done(cancelValue);
    });
    ov.addEventListener('keydown', e => {
        if (settled) return;
        if (e.key === 'Escape') {
            e.preventDefault();
            done(cancelValue);
        } else if (e.key === 'Enter' && !e.isComposing) {
            e.preventDefault();
            if (e.target.dataset.act === 'cancel') done(cancelValue);
            else accept();
        } else if (e.key === 'Tab') {
            const controls = Array.from(ov.querySelectorAll('input, button:not(:disabled)'));
            const first = controls[0], last = controls[controls.length - 1];
            if (e.shiftKey && (document.activeElement === first || !controls.includes(document.activeElement))) {
                e.preventDefault(); last.focus();
            } else if (!e.shiftKey && (document.activeElement === last || !controls.includes(document.activeElement))) {
                e.preventDefault(); first.focus();
            }
        }
    });
    requestAnimationFrame(() => {
        if (settled) return;
        ov.classList.add('active');
        (inp || ov.querySelector('[data-act="ok"]')).focus();
        if (inp) inp.select();
    });
}

// Unified API Wrapper with Bearer Token & 401 Redirect Handler
async function api(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (authToken) headers['Authorization'] = 'Bearer ' + authToken;
    if (options.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';

    const resp = await fetch(path, Object.assign({}, options, { headers }));
    if (resp.status === 401) {
        authToken = '';
        localStorage.removeItem(AUTH_TOKEN_KEY);
        showLoginScreen(true);
        throw new Error('401 Authorization Expired');
    }
    if (!resp.ok) {
        const body = await resp.clone().json().catch(() => ({}));
        const detail = body.detail || body.message;
        throw new Error(detail ? (typeof detail === 'string' ? detail : JSON.stringify(detail)) : `请求失败 (HTTP ${resp.status})`);
    }
    return resp;
}

/**
 * 提交类按钮防重复提交：请求期间 disabled + 文案占位，成功/失败都恢复原状。
 * 同时打上 data-submitting 标记，让 closeModal 知道"正在提交，先别关"。
 * 传 busyText=false 可只禁用不改文案（登录按钮等自带文案的场景）。
 */
async function withBusyButton(btn, fn, busyText) {
    if (!btn) return fn();
    if (btn.disabled) return;            // 已在提交中：直接忽略重复点击
    const prevText = btn.textContent;
    btn.disabled = true;
    btn.setAttribute('data-submitting', '1');
    if (busyText !== false) btn.textContent = busyText || '处理中…';
    try {
        return await fn();
    } finally {
        btn.disabled = false;
        btn.removeAttribute('data-submitting');
        if (busyText !== false) btn.textContent = prevText;
    }
}

/** 操作后端数据后重建 sing-box 配置（节点增删改/导入/停用等必须生效） */
async function applyConfigSilent() {
    try {
        const r = await api('/api/config/apply', { method: 'POST', body: '{}' });
        const result = await r.json();
        if (result.ok !== true) throw new Error(result.message || '后端未确认配置生效');
        return true;
    } catch (e) {
        addLog('WARN', '配置重建失败: ' + e.message);
        return false;
    }
}

function resetLoginButton() {
    const btn = document.querySelector('.btn-login');
    if (btn) {
        btn.innerText = 'INITIALIZE LINK';
        btn.disabled = false;
        btn.style.opacity = '';
        btn.style.background = '';
        btn.style.color = '';
    }
}

let sseReconnectTimer = null;

function showLoginScreen(show) {
    const loginScreen = document.getElementById('login-screen');
    if (show) {
        if (uptimeTimer) { clearInterval(uptimeTimer); uptimeTimer = null; }
        if (sseReconnectTimer) { clearTimeout(sseReconnectTimer); sseReconnectTimer = null; }
        if (sseSource) { sseSource.close(); sseSource = null; }
        resetLoginButton();
        document.body.classList.add('locked');
        if (loginScreen) loginScreen.classList.remove('hidden');
    } else {
        document.body.classList.remove('locked');
        if (loginScreen) loginScreen.classList.add('hidden');
    }
}

async function checkAuth() {
    try {
        const r = await api('/api/auth/check');
        if (r.ok) {
            const st = await api('/api/auth/status');
            const data = await st.json();
            if (data.passwordChangeRequired) {
                showLoginScreen(false);
                const pwdOverlay = document.getElementById('pwd-modal');
                if (pwdOverlay) pwdOverlay.classList.add('active');
                return true; // 初次改密门禁：不提前加载受保护数据或连接 SSE
            } else {
                showLoginScreen(false);
                const pwdOverlay = document.getElementById('pwd-modal');
                if (pwdOverlay) pwdOverlay.classList.remove('active');
            }
            window.__backendMode = true;
            startTrafficSSE();
            loadAllData();
            startUptimeTimer();
            return true;
        }
    } catch (e) {
        authToken = '';
        localStorage.removeItem(AUTH_TOKEN_KEY);
    }
    showLoginScreen(true);
    return false;
}

async function doLogin() {
    const userEl = document.getElementById('login-username');
    const passEl = document.getElementById('login-password');
    const errEl = document.getElementById('login-error');
    const btn = document.querySelector('.btn-login');

    const username = userEl ? userEl.value.trim() : '';
    const password = passEl ? passEl.value : '';
    if (errEl) errEl.textContent = '';

    if (!username || !password) {
        if (errEl) errEl.textContent = '请输入用户名和密码';
        return;
    }
    if (btn) {
        btn.innerText = "AUTHENTICATING...";
        btn.disabled = true;
        btn.style.opacity = "0.6";
    }
    try {
        const r = await fetch('/api/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        const data = await r.json();
        if (!r.ok) {
            if (errEl) errEl.textContent = data.detail || '登录失败';
            if (btn) {
                btn.innerText = "INITIALIZE LINK";
                btn.disabled = false;
                btn.style.opacity = "1";
            }
            return;
        }
        if (btn) {
            btn.innerText = "ACCESS GRANTED";
            btn.style.background = "var(--success)";
            btn.style.color = "var(--bg)";
        }
        authToken = data.token;
        localStorage.setItem(AUTH_TOKEN_KEY, authToken);
        if (passEl) passEl.value = '';

        setTimeout(() => {
            resetLoginButton();
            if (data.passwordChangeRequired) {
                showLoginScreen(false);
                const pwdOverlay = document.getElementById('pwd-modal');
                if (pwdOverlay) pwdOverlay.classList.add('active');
            } else {
                showLoginScreen(false);
                addLog('SUCCESS', '身份验证通过，进入中转枢纽');
                window.__backendMode = true;
                startTrafficSSE();
                loadAllData();
                startUptimeTimer();
            }
        }, 400);
    } catch (e) {
        if (errEl) errEl.textContent = '网络请求失败: ' + e.message;
        if (btn) {
            btn.innerText = "INITIALIZE LINK";
            btn.disabled = false;
            btn.style.opacity = "1";
        }
    }
}

async function doLogout() {
    try {
        if (authToken) {
            await api('/api/auth/logout', { method: 'POST' });
        }
    } catch (e) { }
    authToken = '';
    localStorage.removeItem(AUTH_TOKEN_KEY);
    if (sseSource) { sseSource.close(); sseSource = null; }
    showLoginScreen(true);
    addLog('INFO', '已退出登录');
}

async function doChangePassword(isFirst) {
    const oldPwd = isFirst
        ? (document.getElementById('pwd-old') ? document.getElementById('pwd-old').value : '')
        : (document.getElementById('set-pwd-old') ? document.getElementById('set-pwd-old').value : '');
    const newPwd = isFirst
        ? (document.getElementById('pwd-new') ? document.getElementById('pwd-new').value : '')
        : (document.getElementById('set-pwd-new') ? document.getElementById('set-pwd-new').value : '');
    const confirmPwd = isFirst
        ? (document.getElementById('pwd-confirm') ? document.getElementById('pwd-confirm').value : '')
        : (document.getElementById('set-pwd-confirm') ? document.getElementById('set-pwd-confirm').value : '');

    const errEl = isFirst ? document.getElementById('pwd-error') : document.getElementById('set-pwd-msg');
    if (errEl) errEl.textContent = '';

    if (!oldPwd) { if (errEl) errEl.textContent = '请输入当前密码'; return; }
    if (!newPwd || newPwd.length < 6) { if (errEl) errEl.textContent = '新密码至少 6 位'; return; }
    if (newPwd !== confirmPwd) { if (errEl) errEl.textContent = '两次输入的新密码不一致'; return; }

    try {
        const r = await api('/api/auth/change-password', {
            method: 'POST',
            body: JSON.stringify({ oldPassword: oldPwd, newPassword: newPwd })
        });
        const data = await r.json();
        if (data.token) {
            authToken = data.token;
            localStorage.setItem(AUTH_TOKEN_KEY, authToken);
        }
        if (isFirst) {
            const pwdOverlay = document.getElementById('pwd-modal');
            if (pwdOverlay) pwdOverlay.classList.remove('active');
            showLoginScreen(false);
            window.__backendMode = true;
            startTrafficSSE();
            loadAllData();
            startUptimeTimer();
        } else {
            // 改密会吊销旧 token，立即用新 token 重连 SSE
            startTrafficSSE();
            if (errEl) {
                errEl.style.color = 'var(--success)';
                errEl.textContent = '密码修改成功！';
            }
        }
        addLog('SUCCESS', '系统密码已成功修改');
    } catch (e) {
        if (errEl) errEl.textContent = e.message;
    }
}

async function loadEngineStatus() {
    if (!authToken) return;
    const uptimeEl = document.getElementById('sys-uptime');
    try {
        const r = await api('/api/config/status');
        const data = await r.json();
        if (uptimeEl) uptimeEl.textContent = data.running && Number.isFinite(data.uptime)
            ? formatUptime(Math.max(0, Math.floor(data.uptime))) : '--:--:--';
    } catch (e) {
        if (uptimeEl) uptimeEl.textContent = '--:--:--';
    }
}

function startUptimeTimer() {
    if (uptimeTimer) clearInterval(uptimeTimer);
    if (document.hidden) { uptimeTimer = null; return; }   // 后台不轮询，回到前台由 visibilitychange 拉起
    loadEngineStatus();
    uptimeTimer = setInterval(loadEngineStatus, 10000);
}

// 页面切到后台：停掉所有周期性刷新，避免后台空转请求 + 渲染；
// 回到前台：立即刷一次并恢复定时器（SSE 断线重连由自身 onerror 负责，这里补一次状态刷新）。
document.addEventListener('visibilitychange', function () {
    if (document.hidden) {
        if (uptimeTimer) { clearInterval(uptimeTimer); uptimeTimer = null; }
        return;
    }
    if (!authToken) return;
    // 首登强制改密门禁期间不要触发受保护接口
    const pwdOverlay = document.getElementById('pwd-modal');
    if (pwdOverlay && pwdOverlay.classList.contains('active')) return;
    startUptimeTimer();
    drawTrafficChart(true);   // 回前台补画一帧（内部会重置节流时间戳）
});

// Data Loaders
async function loadAllData() {
    await loadNodes();
    await loadSubs();
    await loadSettings();
    await loadConfig();
}

async function loadNodes() {
    try {
        const r = await api('/api/nodes');
        const data = await r.json();
        nodeState = data.items || [];
        // 先把三个分组下拉（含 Traffic 页筛选）按真实分组填好，后面的图表/表格才能按分组正确过滤
        updateGroupFilterOptions();
        renderNodeMatrix();
        renderNodesTable();
        renderQuickStats();
        renderDashRelayStatus();
        renderTrafficChart();
        renderTrafficTable();
        drawTrafficChart(); // 初始化实时曲线（等待数据时显示提示）
    } catch (e) {
        console.warn('加载节点列表失败:', e);
    }
}

function updateGroupFilterOptions() {
    const groups = new Set(['ALL']);
    nodeState.forEach(n => { if (n.group) groups.add(n.group); });

    const filterGroupSelect = document.getElementById('filter-group');
    const trafficFilterSelect = document.getElementById('traffic-filter');
    const exportGroupSelect = document.getElementById('export-group-select');

    [filterGroupSelect, trafficFilterSelect, exportGroupSelect].forEach(select => {
        if (!select) return;
        const currentVal = select.value || 'ALL';
        select.innerHTML = '';
        groups.forEach(g => {
            const opt = document.createElement('option');
            opt.value = g;
            opt.textContent = g === 'ALL' ? (I18N_DICT['ALL GROUPS'] || 'ALL GROUPS') : g;
            select.appendChild(opt);
        });
        // 停用节点筛选（仅节点列表分组下拉）：支持全部停用及按分组细分停用
        if (select === filterGroupSelect) {
            const disabledNodes = nodeState.filter(n => n.status === 'disabled');
            if (disabledNodes.length > 0) {
                const optAllDisabled = document.createElement('option');
                optAllDisabled.value = '__DISABLED__';
                optAllDisabled.textContent = `停用节点 (全部: ${disabledNodes.length})`;
                select.appendChild(optAllDisabled);

                const disabledGroupCounts = new Map();
                disabledNodes.forEach(n => {
                    const dg = n.group || '默认分组';
                    disabledGroupCounts.set(dg, (disabledGroupCounts.get(dg) || 0) + 1);
                });
                const disabledGroups = Array.from(disabledGroupCounts.keys()).sort((a, b) => a.localeCompare(b, 'zh-CN'));
                disabledGroups.forEach(dg => {
                    const count = disabledGroupCounts.get(dg);
                    const optGroupDisabled = document.createElement('option');
                    optGroupDisabled.value = `__DISABLED__:${dg}`;
                    optGroupDisabled.textContent = `　└ 停用 · ${dg} (${count})`;
                    select.appendChild(optGroupDisabled);
                });
            }
        }
        const optionValues = new Set(Array.from(select.options, option => option.value));
        select.value = optionValues.has(currentVal) ? currentVal : 'ALL';
    });

    // 填充批量导入（内联与弹窗）的分组 datalist，支持选择已有分组或输入新分组
    ['import-group-list', 'modal-import-group-list'].forEach(id => {
        const dl = document.getElementById(id);
        if (!dl) return;
        dl.innerHTML = '';
        groups.forEach(g => {
            if (g === 'ALL') return;
            const opt = document.createElement('option');
            opt.value = g;
            dl.appendChild(opt);
        });
    });
}

/** 仪表盘 Relay Exit Status：渲染全部轮询域名入口（域名:端口 徽标） */
function renderDashRelayStatus() {
    const el = document.getElementById('card-relay-status');
    if (!el) return;
    if (!relayState || relayState.length === 0) {
        el.innerHTML = `<span style="color: var(--dim); border: 1px solid var(--dim); padding: 2px 8px; border-radius: 4px;">暂无域名入口</span>`;
        return;
    }
    // 当前出口：settings.relayExits（后端查 clash API 附加），tag → 节点名
    const exits = (window.__relayExits || {});
    el.innerHTML = relayState.map(rd => {
        const label = `Port ${escapeHtml(rd.port)}`;
        const tip = `socks5://${escapeHtml(rd.authUser || '')}:***@${escapeHtml(rd.domain)}:${escapeHtml(rd.port)}`;
        const exit = exits[rd.id];
        const exitTxt = exit ? ` 出口: ${escapeHtml(exit.name || exit.tag)}` : '';
        return `<span title="${tip}" style="color: var(--success); border: 1px solid var(--success); padding: 2px 8px; border-radius: 4px;">${label}${exitTxt}</span>`;
    }).join('');
}

function renderQuickStats() {
    const totalNodes = nodeState.length;
    const onlineNodes = nodeState.filter(n => n.status === 'online').length;
    const ports = new Set(nodeState.map(n => n.port).filter(Boolean));

    let pingSum = 0, pingCount = 0;
    let totalUp = 0, totalDown = 0;
    nodeState.forEach(n => {
        if (n.ping > 0) { pingSum += n.ping; pingCount++; }
        totalUp += (n.upTraffic || 0);
        totalDown += (n.downTraffic || 0);
    });
    const avgPing = pingCount > 0 ? Math.round(pingSum / pingCount) : 0;
    const totalTraffic = totalUp + totalDown;

    const setVal = (id, val) => {
        const el = document.getElementById(id);
        if (el) el.innerText = val;
    };

    setVal('qs-inbound-ports', ports.size);
    setVal('qs-total-nodes', totalNodes);
    setVal('qs-online-count', onlineNodes);
    setVal('qs-avg-ping', avgPing > 0 ? `${avgPing} ms` : '-- ms');
    setVal('qs-total-traffic', formatBytes(totalTraffic));
    setVal('card-traffic-total', formatBytes(totalTraffic));

    // 分组统计：按真实分组名聚合（非质量分类），所有分组各显示一个 pill
    const groupEl = document.getElementById('qs-group-stats');
    if (groupEl) {
        const byGroup = {};
        nodeState.forEach(n => {
            const g = (n.group || '默认分组').trim() || '默认分组';
            byGroup[g] = (byGroup[g] || 0) + 1;
        });
        const entries = Object.entries(byGroup).sort((a, b) => b[1] - a[1]);
        groupEl.innerHTML = entries.map(([g, cnt]) => {
            const label = escapeHtml(g);
            const online = nodeState.filter(n => (n.group || '默认分组') === g && n.status === 'online').length;
            return `<span class="stat-pill" title="在线 ${online}/${cnt}" style="margin: 0;">${label}: <span class="val" style="color: ${online > 0 ? 'var(--success)' : 'inherit'}">${cnt}</span></span>`;
        }).join('');
    }

    const trafficDetail = document.getElementById('card-traffic-detail');
    if (trafficDetail) {
        trafficDetail.textContent = `Total Traffic: ${formatBytes(totalTraffic)} (Up: ${formatBytes(totalUp)} | Down: ${formatBytes(totalDown)})`;
    }
}

function renderNodeMatrix() {
    const grid = document.getElementById('node-matrix-grid');
    if (!grid) return;
    const total = nodeState.length;
    const online = nodeState.filter(n => n.status === 'online').length;

    const summaryEl = document.getElementById('matrix-status-summary');
    if (summaryEl) summaryEl.textContent = `ONLINE ${online} / TOTAL ${total}`;

    const ratioEl = document.getElementById('card-online-ratio');
    if (ratioEl) ratioEl.textContent = `${online} / ${total}`;

    const pctEl = document.getElementById('card-online-pct');
    if (pctEl) pctEl.textContent = total > 0 ? Math.round((online / total) * 100) + '%' : '0%';

    // 增量更新：点数不变时只改 className/title（SSE 每 2s 驱动，防整版重建闪烁）
    if (grid.children.length === nodeState.length && nodeState.length > 0) {
        nodeState.forEach((n, i) => {
            const dot = grid.children[i];
            if (!dot) return;
            const cls = 'node-dot ' + (n.status || 'offline');
            if (dot.className !== cls) {
                dot.className = cls + ' flash';
                setTimeout(() => dot.classList.remove('flash'), 900);
            }
            dot.title = `${n.name} (${n.port}) - ${n.status || 'offline'} [${n.ping || 0}ms]`;
        });
        return;
    }
    const prevScrollTop = grid.scrollTop;
    grid.innerHTML = '';
    nodeState.forEach(n => {
        const dot = document.createElement('div');
        dot.className = `node-dot ${n.status || 'offline'}`;
        dot.title = `${n.name} (${n.port}) - ${n.status || 'offline'} [${n.ping || 0}ms]`;
        grid.appendChild(dot);
    });
    if (prevScrollTop) grid.scrollTop = prevScrollTop;
}

/** 节点三态归一：disabled 独立一态，online 仅 status==='online'，其余都算 offline */
function nodeStatusOf(node) {
    if (node.status === 'disabled') return 'disabled';
    return node.status === 'online' ? 'online' : 'offline';
}

function getFilteredNodes() {
    const groupSelect = document.getElementById('filter-group');
    const statusSelect = document.getElementById('filter-status');
    const searchInput = document.getElementById('search-keyword');
    const selectedGroup = groupSelect ? groupSelect.value : 'ALL';
    const statusFilter = statusSelect ? statusSelect.value : 'ALL';
    const keyword = searchInput ? searchInput.value.trim().toLowerCase() : '';
    const isDisabledView = selectedGroup === '__DISABLED__' ||
        (selectedGroup && selectedGroup.startsWith('__DISABLED__:'));

    return nodeState.filter(node => {
        const status = nodeStatusOf(node);
        // 停用节点独立视图：__DISABLED__ 只看停用；__DISABLED__:xxx 按特定分组看停用；普通列表排除 disabled。
        // 显式状态筛选（online/offline/disabled）优先于分组视图的隐含状态，让停用节点也能在普通视图被单独筛出。
        if (statusFilter !== 'ALL') {
            if (status !== statusFilter) return false;
        } else if (isDisabledView) {
            if (status !== 'disabled') return false;
        } else if (status === 'disabled') {
            return false;
        }
        if (isDisabledView) {
            const targetGroup = selectedGroup.slice('__DISABLED__'.length).replace(/^:/, '');
            if (targetGroup && (node.group || '默认分组') !== targetGroup) return false;
        } else if (selectedGroup !== 'ALL' && node.group !== selectedGroup) {
            return false;
        }
        if (keyword) {
            const nameMatch = (node.name || '').toLowerCase().includes(keyword);
            const ipMatch = (node.exitIp || '').toLowerCase().includes(keyword);
            const portMatch = String(node.port || '').includes(keyword);
            if (!nameMatch && !ipMatch && !portMatch) return false;
        }
        return true;
    });
}

// ---------- 本地排序 / 分页 / 概览计数（纯前端，不产生额外后端请求） ----------
const nodeViewState = { sortKey: '', sortDir: 1, page: 1, pageSize: 50 };

/** 按表头选择排序（port/name/ping/traffic），未选择时保持后端顺序 */
function applyNodeSort(list) {
    const key = nodeViewState.sortKey;
    if (!key) return list;
    const dir = nodeViewState.sortDir;
    const metric = (n) => {
        if (key === 'port') return Number(n.port) || 0;
        if (key === 'ping') return n.ping > 0 ? Number(n.ping) : (dir > 0 ? Number.MAX_SAFE_INTEGER : -1);
        if (key === 'traffic') return (n.upTraffic || 0) + (n.downTraffic || 0);
        if (key === 'name') return (n.name || '').toLowerCase();
        return '';
    };
    return list.slice().sort((a, b) => {
        const va = metric(a);
        const vb = metric(b);
        if (typeof va === 'string' || typeof vb === 'string') {
            return String(va).localeCompare(String(vb), 'zh-CN') * dir;
        }
        if (va === vb) {
            return String(a.name || '').localeCompare(String(b.name || ''), 'zh-CN');
        }
        return (va - vb) * dir;
    });
}

/** 概览计数：在线 X / 离线 Y / 停用 Z（基于已加载的全部节点，不受筛选影响） */
function updateNodeOverviewCounts() {
    let online = 0, offline = 0, disabled = 0;
    nodeState.forEach(n => {
        const s = nodeStatusOf(n);
        if (s === 'online') online++;
        else if (s === 'disabled') disabled++;
        else offline++;
    });
    const setVal = (id, val) => {
        const el = document.getElementById(id);
        if (el) el.textContent = val;
    };
    setVal('nodes-count-online', online);
    setVal('nodes-count-offline', offline);
    setVal('nodes-count-disabled', disabled);
    setVal('nodes-count-total', nodeState.length);
}

/** 本地分页：pageSize<=0 表示「全部」不分页 */
function packNodePage(list) {
    const size = Number(nodeViewState.pageSize) || 0;
    const total = list.length;
    const pages = size > 0 ? Math.max(1, Math.ceil(total / size)) : 1;
    if (!Number.isFinite(nodeViewState.page) || nodeViewState.page < 1) nodeViewState.page = 1;
    if (nodeViewState.page > pages) nodeViewState.page = pages;
    const totalEl = document.getElementById('nodes-pager-total');
    if (totalEl) totalEl.textContent = total;
    const infoEl = document.getElementById('nodes-page-info');
    if (infoEl) infoEl.textContent = `${nodeViewState.page} / ${pages}`;
    const prevBtn = document.getElementById('nodes-page-prev');
    if (prevBtn) prevBtn.disabled = nodeViewState.page <= 1;
    const nextBtn = document.getElementById('nodes-page-next');
    if (nextBtn) nextBtn.disabled = nodeViewState.page >= pages;
    if (size <= 0) return list;
    const start = (nodeViewState.page - 1) * size;
    return list.slice(start, start + size);
}

/** 当前页要渲染的节点（筛选 → 排序 → 分页），渲染与增量同步必须共用，否则 SSE 每次都会判定不一致而全表重建 */
function getVisibleNodes() {
    updateNodeOverviewCounts();
    return packNodePage(applyNodeSort(getFilteredNodes()));
}

function setNodePageSize(v) {
    const size = parseInt(v, 10);
    nodeViewState.pageSize = isNaN(size) ? 50 : size;
    nodeViewState.page = 1;
    renderNodesTable();
}

function gotoNodePage(delta) {
    nodeViewState.page += delta;
    renderNodesTable();
}

/** 筛选条件变化后回到第一页 */
function resetNodeFilterView() {
    nodeViewState.page = 1;
    renderNodesTable();
}

/** 表头排序箭头状态 */
function syncSortCaret() {
    document.querySelectorAll('#nodes .data-table th[data-sort]').forEach(th => {
        const active = th.getAttribute('data-sort') === nodeViewState.sortKey;
        th.classList.toggle('sorted', active);
        const caret = th.querySelector('.sort-caret');
        if (caret) caret.textContent = active ? (nodeViewState.sortDir === 1 ? '▲' : '▼') : '';
    });
}

document.addEventListener('click', function (e) {
    const target = e.target;
    if (!target || typeof target.closest !== 'function') return;
    const th = target.closest('#nodes .data-table th[data-sort]');
    if (!th) return;
    const key = th.getAttribute('data-sort');
    if (nodeViewState.sortKey === key) {
        nodeViewState.sortDir = nodeViewState.sortDir === 1 ? -1 : 1;
    } else {
        nodeViewState.sortKey = key;
        nodeViewState.sortDir = 1;
    }
    nodeViewState.page = 1;
    syncSortCaret();
    renderNodesTable();
});

// ---------- 出口 IP 情报渲染（旧版 renderExitIp 移植） ----------

function exitTypeLabel(type, risk) {
    const map = { residential: '住宅', hosting: '数据中心', proxy: '代理/VPN', unknown: '' };
    const label = map[type];
    if (label) return label;
    if (type === 'unknown' && risk != null) {
        if (risk <= 30) return '住宅/ISP';
        if (risk <= 70) return '数据中心';
        return '代理/VPN';
    }
    return '';
}

function exitScoreClass(score) {
    if (score == null || score === '') return '';
    return score >= 80 ? 'high' : (score >= 50 ? 'mid' : 'low');
}

function exitRiskClass(risk) {
    if (risk == null || risk === '') return '';
    return risk <= 50 ? 'low' : (risk <= 70 ? 'mid' : 'high');
}

/** 订阅来源徽标：subName 优先，空则按 subId 从订阅列表反查；stale 警示色 */
function renderSubBadge(n) {
    let sn = n.subName;
    if (!sn && n.subId && subState && subState.length) {
        const hit = subState.find(s => s.id === n.subId);
        sn = hit ? (hit.name || '') : '';
    }
    if (!sn) return '';
    const cls = n.stale ? 'sub-tag stale' : 'sub-tag';
    return `<span class="${cls}" title="来自订阅 ${escapeHtml(sn)}${n.stale ? ' · 订阅刷新失败，使用上次快照' : ''}">${escapeHtml(sn)}</span>`;
}

/** 出口 IP 完整情报：国旗/类型徽标/纯净度/风控值/归属地 tooltip（后端字段已有） */
function renderExitIp(n) {
    const esc = v => escapeHtml(v);
    const flag = esc(n.exitFlag || '');
    const typeLabel = exitTypeLabel(n.exitType, n.exitRisk);
    const score = n.exitScore;
    const hasScore = score > 0;
    const scoreBadge = hasScore ? `<span class="exit-score ${exitScoreClass(score)}">${esc(score)}</span>` : '';
    const typeBadge = typeLabel ? `<span class="exit-badge ${esc(n.exitType || 'unknown')}">${esc(typeLabel)}</span>` : '';
    const risk = n.exitRisk;
    const hasRisk = risk != null && risk !== '';
    const riskBadge = hasRisk ? `<span class="exit-risk ${exitRiskClass(risk)}" title="风控值: ${esc(risk)}/100（越低越安全）">风控${esc(risk)}</span>` : '';
    const city = esc(n.exitCity || '');
    const country = esc(n.exitCountry || '');
    const tooltip = [esc(n.exitIp), country ? `归属地: ${country}${city ? ' ' + city : ''}` : '', typeLabel ? `类型: ${typeLabel}` : '', hasScore ? `纯净度: ${esc(score)}/100` : '', hasRisk ? `风控值: ${esc(risk)}/100（越低越安全）` : ''].filter(Boolean).join('\n');
    const ip = esc(n.exitIp) || 'N/A';
    const ipTxt = ip === 'N/A' ? 'N/A' : `<span class="ipaddr" title="${tooltip}">${ip}</span>`;
    const badges = [flag ? `<span class="flag">${flag}</span>` : '', ipTxt, typeBadge, scoreBadge, riskBadge].filter(Boolean).join('');
    return badges ? `<span class="exit-ip-cell">${badges}</span>` : 'N/A';
}

function renderNodesTable() {
    const tbody = document.getElementById('nodes-tbody');
    if (!tbody) return;
    syncSortCaret();   // 重建后恢复排序箭头（SSE 增量重建也不会丢状态）

    const scrollY = window.scrollY || document.documentElement.scrollTop;
    const scrollX = window.scrollX || document.documentElement.scrollLeft;
    const wrapper = tbody.closest('.panel-wrapper');
    const wrapperLeft = wrapper ? wrapper.scrollLeft : 0;
    const wrapperTop = wrapper ? wrapper.scrollTop : 0;

    tbody.innerHTML = '';

    const groupSelect = document.getElementById('filter-group');
    const selectedGroup = groupSelect ? groupSelect.value : 'ALL';
    const nodes = getVisibleNodes();
    if (nodes.length === 0) {
        tbody.innerHTML = `<tr><td colspan="11" style="text-align: center; color: var(--rock); padding: 24px;">暂无节点数据</td></tr>`;
        syncNodeSelection();
        syncProbeButtons();
        if (wrapper) {
            wrapper.scrollLeft = wrapperLeft;
            wrapper.scrollTop = wrapperTop;
        }
        window.scrollTo(scrollX, scrollY);
        return;
    }

    // 当查看全部停用节点且存在多个分组时，按分组聚类排序并渲染分组小标题隔断
    const isAllDisabledView = selectedGroup === '__DISABLED__';
    const distinctGroups = isAllDisabledView ? Array.from(new Set(nodes.map(n => n.group || '默认分组'))) : [];
    const groupCounts = new Map();
    nodes.forEach(n => {
        const group = n.group || '默认分组';
        groupCounts.set(group, (groupCounts.get(group) || 0) + 1);
    });
    if (isAllDisabledView && distinctGroups.length > 1) {
        nodes.sort((a, b) => (a.group || '默认分组').localeCompare(b.group || '默认分组', 'zh-CN'));
    }

    const esc = escapeHtml;
    let lastGroup = null;
    nodes.forEach(node => {
        const curGroup = node.group || '默认分组';
        if (isAllDisabledView && distinctGroups.length > 1 && curGroup !== lastGroup) {
            lastGroup = curGroup;
            const groupCount = groupCounts.get(curGroup);
            const headerTr = document.createElement('tr');
            headerTr.className = 'group-header-row';
            headerTr.innerHTML = `
                <td colspan="11" style="background: rgba(255, 255, 255, 0.035); padding: 6px 12px; font-size: 11px; border-top: 1px solid var(--border); border-bottom: 1px solid var(--border);">
                    <span class="group-tag" style="margin-right: 8px;">${esc(curGroup)}</span>
                    <span style="color: var(--rock);">停用节点 (${groupCount} 个)</span>
                </td>`;
            tbody.appendChild(headerTr);
        }

        const isSelected = selectedNodeIds.has(node.id);
        const totalNodeTraffic = (node.upTraffic || 0) + (node.downTraffic || 0);
        const isDisabled = node.status === 'disabled';
        const statusTitle = isDisabled ? '已停用（连续探活失败自动）' : (node.status || 'offline');
        const tr = document.createElement('tr');
        tr.setAttribute('data-id', node.id);
        tr.setAttribute('data-group', curGroup);
        tr.innerHTML = `
            <td><input type="checkbox" class="chk-node" data-id="${esc(node.id)}" ${isSelected ? 'checked' : ''} onchange="toggleSelectNode(${inlineJsArg(node.id)})"></td>
            <td data-cell="status"><span class="status-indicator ${esc(node.status) || 'offline'}" title="${esc(statusTitle)}"></span></td>
            <td style="font-family: var(--font-mono);"><input type="number" class="port-input" value="${esc(node.port)}" onchange="updateNodePort(${inlineJsArg(node.id)}, this.value)" style="width:72px; background:transparent; border:1px solid var(--dim); color:inherit; border-radius:4px; padding:2px 6px; font-family:var(--font-mono); font-size:11px;"></td>
            <td><span class="group-tag">${esc(node.group) || '默认分组'}</span></td>
            <td style="font-family: var(--font-mono);">${esc(node.protocol) || 'mixed'}</td>
            <td style="font-family: var(--font-mono);">${esc(node.entryProto) || 'mixed'}</td>
            <td data-cell="name"><strong>${esc(node.name) || '未命名'}</strong>${renderSubBadge(node)}${isDisabled ? ' <span class="proto-tag" style="background:#5a5348; color:#e8e2d8;">停用</span>' : ''}</td>
            <td style="font-size:12px;" data-cell="exitip">${renderExitIp(node)}</td>
            <td data-cell="ping" style="font-family: var(--font-mono); color: ${node.ping > 0 ? (node.ping < 200 ? 'var(--success)' : 'var(--rock)') : 'var(--danger)'}">${node.ping > 0 ? node.ping + ' ms' : '--'}</td>
            <td data-cell="traffic" style="font-family: var(--font-mono);">${formatBytes(totalNodeTraffic)}</td>
            <td data-cell="actions" style="text-align: center;">${_nodeActionsHtml(node)}</td>
        `;
        tbody.appendChild(tr);
    });

    syncNodeSelection();
    syncProbeButtons();

    if (wrapper) {
        wrapper.scrollLeft = wrapperLeft;
        wrapper.scrollTop = wrapperTop;
    }
    window.scrollTo(scrollX, scrollY);
}

/** 节点行操作按钮列 HTML（renderNodesTable / syncNodesTable 共用，状态切换时局部重建） */
function _nodeActionsHtml(node) {
    const esc = escapeHtml;
    const pinging = bulkProbeRunning || pendingProbeIds.has(node.id);
    const isDisabled = node.status === 'disabled';
    // 操作列 5 个按钮：紧凑图标 + 两字标签，允许换行（配合窄屏横向滚动不裁切）。
    // 图标不能单独承担语义：触屏没有 hover 提示、读屏也只读得到文案，所以每个按钮
    // 保留可见标签并补 aria-label（回归用例同样按可见文案断言「停用」）。
    const btnStyle = 'min-width:24px; padding:2px 6px;';
    return `
        <div style="display:flex; gap:3px; justify-content:center; align-items:center; flex-wrap: wrap;">
            <button class="btn-action probe-action ${pinging ? 'is-probing' : ''}" style="${btnStyle}" onclick="pingSingleNode(${inlineJsArg(node.id)})" data-probe-id="${esc(node.id)}" title="${pinging ? '正在测活，请稍候' : '探活：立即测试该节点延迟'}" aria-label="${pinging ? '测活中' : '探活'}" aria-busy="${pinging ? 'true' : 'false'}" ${pinging ? 'disabled' : ''}>${pinging ? '<span class="probe-spinner" aria-hidden="true"></span><span>测活中</span>' : '⏱ 探活'}</button>
            <button class="btn-action" style="${btnStyle}" onclick="openEditNodeModal(${inlineJsArg(node.id)})" title="编辑节点参数" aria-label="编辑">✎ 编辑</button>
            <button class="btn-action" style="${btnStyle}" onclick="exportSingleNode(${inlineJsArg(node.id)})" title="导出该节点链接" aria-label="导出">⤓ 导出</button>
            <button class="btn-action ${!isDisabled ? 'danger' : ''}" style="${btnStyle}" onclick="toggleNodeEnable(${inlineJsArg(node.id)})" title="${!isDisabled ? '停用该节点（不再分发到配置）' : '启用该节点'}" aria-label="${!isDisabled ? '停用' : '启用'}">${!isDisabled ? '⏸ 停用' : '▶ 启用'}</button>
            <button class="btn-action danger" style="${btnStyle}" onclick="deleteSingleNode(${inlineJsArg(node.id)})" title="删除该节点" aria-label="删除">✕ 删除</button>
        </div>`;
}

/** 增量同步节点表（SSE 每 2s 驱动）：行集合不变时只 diff 状态点/延迟/流量，
    状态变化才重建操作列/名称列——不再全表 innerHTML 重建（端口输入框失焦+行闪烁根治） */
function syncNodesTable() {
    const tbody = document.getElementById('nodes-tbody');
    if (!tbody) return;
    const nodes = getVisibleNodes();
    const rows = Array.from(tbody.querySelectorAll('tr[data-id]'));
    if (nodes.length === 0 || rows.length !== nodes.length) { renderNodesTable(); return; }
    const rowById = Object.create(null);
    rows.forEach(r => { rowById[r.getAttribute('data-id')] = r; });
    const selectedGroup = document.getElementById('filter-group')?.value || 'ALL';
    const isAllDisabledView = selectedGroup === '__DISABLED__';
    const distinctGroups = isAllDisabledView ? new Set(nodes.map(n => n.group || '默认分组')) : new Set();
    if (isAllDisabledView && distinctGroups.size > 1) {
        nodes.sort((a, b) => (a.group || '默认分组').localeCompare(b.group || '默认分组', 'zh-CN'));
    }
    for (const [index, n] of nodes.entries()) {
        if (!rowById[n.id] || rows[index].getAttribute('data-id') !== n.id ||
            rows[index].getAttribute('data-group') !== (n.group || '默认分组')) {
            renderNodesTable(); return;
        }
    }
    const expectedHeaders = isAllDisabledView && distinctGroups.size > 1 ? distinctGroups.size : 0;
    if (tbody.querySelectorAll('tr.group-header-row').length !== expectedHeaders) {
        renderNodesTable(); return;
    }
    const esc = escapeHtml;
    nodes.forEach(n => {
        const tr = rowById[n.id];
        // 状态点（变化时闪烁提示，动画由 CSS statusFlash 提供）
        const dot = tr.querySelector('.status-indicator');
        let statusChanged = false;
        if (dot) {
            const cls = 'status-indicator ' + (n.status || 'offline');
            if (dot.className !== cls) {
                dot.className = cls + ' flash';
                setTimeout(() => dot.classList.remove('flash'), 900);
                statusChanged = true;
            }
        }
        const pingTd = tr.querySelector('td[data-cell="ping"]');
        if (pingTd) {
            pingTd.style.color = n.ping > 0 ? (n.ping < 200 ? 'var(--success)' : 'var(--rock)') : 'var(--danger)';
            pingTd.textContent = n.ping > 0 ? n.ping + ' ms' : '--';
        }
        const trafficTd = tr.querySelector('td[data-cell="traffic"]');
        if (trafficTd) trafficTd.textContent = formatBytes((n.upTraffic || 0) + (n.downTraffic || 0));
        const exitipTd = tr.querySelector('td[data-cell="exitip"]');
        if (exitipTd) {
            const newExitHtml = renderExitIp(n);
            if (exitipTd.innerHTML !== newExitHtml) {
                exitipTd.innerHTML = newExitHtml;
            }
        }
        if (statusChanged) {
            // 启用/停用按钮文案、停用徽标随状态重建；其余列不动
            const actTd = tr.querySelector('td[data-cell="actions"]');
            if (actTd) actTd.innerHTML = _nodeActionsHtml(n);
            const isDisabled = n.status === 'disabled';
            const nameTd = tr.querySelector('td[data-cell="name"]');
            if (nameTd) {
                nameTd.innerHTML = `<strong>${esc(n.name) || '未命名'}</strong>${renderSubBadge(n)}${isDisabled ? ' <span class="proto-tag" style="background:#5a5348; color:#e8e2d8;">停用</span>' : ''}`;
            }
        }
    });
    syncNodeSelection();
    syncProbeButtons();
}

/** 行内端口编辑：PATCH 端口并重建配置；失败恢复原值 */
async function updateNodePort(id, val) {
    const port = parseInt(val, 10);
    if (!port || port < 1024 || port > 65535) {
        addLog('WARN', '端口无效（1024-65535）');
        renderNodesTable();
        const input = document.querySelector(`tr[data-id="${id}"] .port-input`);
        if (input) {
            input.focus({ preventScroll: true });
            input.select();
        }
        return;
    }
    try {
        await api(`/api/nodes/${id}/port`, {
            method: 'PUT',
            body: JSON.stringify({ port: port })
        });
        addLog('INFO', `节点端口已改为 ${port}`);
        await applyConfigSilent();
        await loadNodes();
    } catch (e) {
        addLog('ERROR', '端口更新失败: ' + e.message);
        renderNodesTable();
        const input = document.querySelector(`tr[data-id="${id}"] .port-input`);
        if (input) {
            input.focus({ preventScroll: true });
            input.select();
        }
    }
}

/** 单节点导出：生成文本写导出框 + 切 tab + 复制剪贴板 */
async function exportSingleNode(nodeId) {
    const node = nodeState.find(n => n.id === nodeId);
    if (!node) return;
    const protoSel = document.getElementById('export-proto-select') ? document.getElementById('export-proto-select').value : 'both';
    const exportType = document.getElementById('export-type-select') ? document.getElementById('export-type-select').value : 'converted';
    const vpsIp = getExportHost();
    const uriLines = exportNodeLines(node, vpsIp, protoSel, exportType);
    if (uriLines.length === 0) {
        showToast(`节点 [${node.name}] 没有可导出的原始链接`, 'warn');
        addLog('WARN', `节点 [${node.name}] 没有可导出的原始链接`);
        updateExportSkipHint(1, exportType);
        return;
    }
    updateExportSkipHint(0, exportType);
    const headerPrefix = exportType === 'original' ? '# 原始节点链接导出\n' : '';
    const safeName = String(node.name || '').replace(/[\r\n]+/g, ' ');
    const text = `${headerPrefix}# 节点: ${safeName} | 协议: ${(node.protocol || '').toUpperCase()}${exportType === 'original' ? ' | 原始链接' : ''}\n${uriLines.join('\n')}`;
    const area = document.getElementById('export-text-area');
    if (area) {
        area.value = text;
        const exportNav = document.querySelector('.nav-item[data-target="export"]');
        if (exportNav) exportNav.click();
    }
    copyToClipboard(text);
    addLog('SUCCESS', `已生成节点 [${node.name}] 的${exportType === 'original' ? '原始链接' : '中转链接'}`);
}

// Checkbox and Toolbar Handlers
function syncNodeSelection() {
    document.querySelectorAll('#nodes-tbody .chk-node').forEach(chk => {
        chk.checked = selectedNodeIds.has(chk.dataset.id);
    });
    // 用当前可见（已排序/分页）集合，保证表头全选框只代表本页，避免跨页静默全选
    const nodes = getVisibleNodes();
    const count = nodes.filter(n => selectedNodeIds.has(n.id)).length;
    const master = document.getElementById('chk-all');
    if (master) {
        master.checked = nodes.length > 0 && count === nodes.length;
        master.indeterminate = count > 0 && count < nodes.length;
    }
}

function toggleSelectAll(master) {
    // 全选只作用于当前页，跨页选择需逐页勾选
    const nodes = getVisibleNodes();
    if (master.checked) {
        nodes.forEach(n => selectedNodeIds.add(n.id));
    } else {
        nodes.forEach(n => selectedNodeIds.delete(n.id));
    }
    syncNodeSelection();
}

function toggleSelectNode(id) {
    if (selectedNodeIds.has(id)) {
        selectedNodeIds.delete(id);
    } else {
        selectedNodeIds.add(id);
    }
    syncNodeSelection();
}

const filterGroupEl = document.getElementById('filter-group');
if (filterGroupEl) filterGroupEl.addEventListener('change', resetNodeFilterView);
// 搜索 250ms 防抖：输入过程中不每次按键都全量重渲染整张节点表
let nodeSearchTimer = null;
const searchKeywordEl = document.getElementById('search-keyword');
if (searchKeywordEl) searchKeywordEl.addEventListener('input', function () {
    if (nodeSearchTimer) clearTimeout(nodeSearchTimer);
    nodeSearchTimer = setTimeout(function () {
        nodeSearchTimer = null;
        resetNodeFilterView();
    }, 250);
});

// Ping / Probe Handlers
function syncProbeButtons() {
    document.querySelectorAll('[data-probe-id]').forEach(btn => {
        const busy = bulkProbeRunning || pendingProbeIds.has(btn.dataset.probeId);
        btn.disabled = busy;
        btn.classList.toggle('is-probing', busy);
        btn.setAttribute('aria-busy', busy ? 'true' : 'false');
        btn.setAttribute('aria-label', busy ? '测活中' : '探活');
        const markup = busy
            ? '<span class="probe-spinner" aria-hidden="true"></span><span>测活中</span>'
            : '⏱ 探活';
        if (btn.innerHTML !== markup) btn.innerHTML = markup;
        btn.title = busy ? '正在测活，请稍候' : '探活：立即测试该节点延迟';
    });
    document.querySelectorAll('[data-probe-all]').forEach(btn => {
        btn.disabled = bulkProbeRunning || pendingProbeIds.size > 0;
        btn.classList.toggle('is-probing', bulkProbeRunning);
        btn.setAttribute('aria-busy', bulkProbeRunning ? 'true' : 'false');
        if (bulkProbeRunning) {
            const markup = '<span class="probe-spinner" aria-hidden="true"></span><span>批量探活中…</span>';
            if (btn.innerHTML !== markup) btn.innerHTML = markup;
        } else {
            const label = L('Probe All');
            if (btn.textContent !== label) btn.textContent = label;
        }
    });
}

function reportProbeResults(results) {
    // 后端契约是裸数组；兼容旧镜像 / 反代包装的 { items: [...] } 形态，避免整段 UI 因格式差异报错
    const list = Array.isArray(results) ? results : (results && Array.isArray(results.items) ? results.items : null);
    if (!list) throw new Error('探活响应格式错误');
    if (list.length === 0) {
        addLog('WARN', '探活未返回结果，后台可能正在测活，请稍后重试');
        showToast('后台测活繁忙或无可测节点，请稍后重试', 'warn');
        return;
    }
    list.forEach(res => {
        if (res && res.error) {
            addLog('WARN', `节点 ${res.id || ''}: ${res.error}`);
            showToast(res.error, 'warn');
        }
    });
    addLog('INFO', `探活完成，返回 ${list.length} 个结果（在线 ${list.filter(r => r && r.status === 'online').length} 个）`);
}

function showSingleProbeResult(id, results) {
    const list = Array.isArray(results) ? results : (results && Array.isArray(results.items) ? results.items : null);
    const result = list && list.find(item => item && item.id === id);
    if (!result || result.error) return;
    if (result.status === 'online') {
        const ping = Number(result.ping);
        const latency = Number.isFinite(ping) && ping > 0 ? ' · ' + ping + ' ms' : '';
        showToast('测活完成：在线' + latency, 'success', 2600);
        return;
    }
    const statusText = result.status === 'disabled' ? '已停用' : '离线';
    showToast('测活完成：' + statusText, 'warn', 2600);
}

async function triggerPingAll() {
    if (bulkProbeRunning || pendingProbeIds.size > 0) return;
    bulkProbeRunning = true;
    syncProbeButtons();
    addLog('INFO', '开始批量探活所有节点...');
    try {
        const r = await api('/api/nodes/ping', {
            method: 'POST',
            body: JSON.stringify({ all: true, includeDisabled: true, manual: true })
        });
        reportProbeResults(await r.json());
        await loadNodes();
    } catch (e) {
        addLog('ERROR', '探活失败: ' + e.message);
    } finally {
        bulkProbeRunning = false;
        syncProbeButtons(); // 恢复 loadNodes / SSE 重建后的当前按钮，不依赖旧 DOM 引用
    }
}

async function pingSingleNode(id) {
    if (bulkProbeRunning || pendingProbeIds.has(id)) return;
    pendingProbeIds.add(id);
    syncProbeButtons();
    const node = nodeState.find(n => n.id === id);
    addLog('INFO', `正在探活节点 [${node ? node.name : id}]...`);
    try {
        const r = await api('/api/nodes/ping', {
            method: 'POST',
            body: JSON.stringify({ ids: [id], all: false, includeDisabled: true, manual: true })
        });
        const results = await r.json();
        reportProbeResults(results);
        showSingleProbeResult(id, results);
        await loadNodes();
    } catch (e) {
        addLog('ERROR', '节点探活失败: ' + e.message);
        showToast('节点探活失败：' + e.message, 'warn');
    } finally {
        pendingProbeIds.delete(id);
        syncProbeButtons();
    }
}

// Node Edit Modal
function toggleEditRawLinkBar() {
    const bar = document.getElementById('edit-raw-link-bar');
    if (!bar) return;
    const isHidden = bar.style.display === 'none';
    bar.style.display = isHidden ? 'block' : 'none';
    if (isHidden) {
        const inp = document.getElementById('edit-raw-link-input');
        if (inp) { inp.value = ''; inp.focus(); }
        const msg = document.getElementById('edit-raw-link-msg');
        if (msg) msg.textContent = '';
    }
}

function handleEditRawProtoChange() {
    const protoEl = document.getElementById('edit-raw-protocol');
    const p = (protoEl ? protoEl.value : 'socks5').toLowerCase();

    const socksGroup = document.getElementById('edit-raw-socks-group');
    const ssGroup = document.getElementById('edit-raw-ss-group');
    const uuidGroup = document.getElementById('edit-raw-uuid-group');
    const passSniGroup = document.getElementById('edit-raw-pass-sni-group');
    const flowGroup = document.getElementById('edit-raw-flow-group');
    const secGroup = document.getElementById('edit-raw-security-group');
    const genPassGroup = document.getElementById('edit-raw-generic-pass-group');

    if (socksGroup) socksGroup.style.display = (p === 'socks5' || p === 'http') ? 'flex' : 'none';
    if (ssGroup) ssGroup.style.display = (p === 'shadowsocks') ? 'flex' : 'none';
    if (uuidGroup) uuidGroup.style.display = (p === 'vmess' || p === 'vless' || p === 'tuic') ? 'flex' : 'none';
    if (flowGroup) flowGroup.style.display = (p === 'vless') ? 'block' : 'none';
    if (secGroup) secGroup.style.display = (p === 'vmess') ? 'block' : 'none';
    if (passSniGroup) passSniGroup.style.display = (p === 'trojan' || p === 'hysteria2' || p === 'tuic') ? 'flex' : 'none';
    if (genPassGroup) genPassGroup.style.display = (p === 'trojan' || p === 'hysteria2' || p === 'tuic') ? 'block' : 'none';
}

function normalizeEditProto(proto) {
    const p = String(proto || 'socks5').trim().toLowerCase();
    if (p === 'ss') return 'shadowsocks';
    if (p === 'socks') return 'socks5';
    if (p === 'https') return 'http';
    return p || 'socks5';
}

function fillEditRawFieldsFromConfig(proto, raw) {
    if (!raw) raw = {};
    const p = (proto || '').toLowerCase();

    // server & port
    const srv = raw.server || raw.address || '';
    const sp = raw.server_port || raw.port || '';
    const srvEl = document.getElementById('edit-raw-server');
    const spEl = document.getElementById('edit-raw-port');
    if (srvEl) srvEl.value = srv;
    if (spEl) spEl.value = sp;

    // SOCKS / HTTP
    const userEl = document.getElementById('edit-raw-user');
    const passEl = document.getElementById('edit-raw-pass');
    if (userEl) userEl.value = raw.username || '';
    if (passEl) passEl.value = raw.password || '';

    // Shadowsocks
    const ssMethodEl = document.getElementById('edit-raw-ss-method');
    const ssPassEl = document.getElementById('edit-raw-ss-pass');
    if (ssMethodEl) ssMethodEl.value = raw.method || raw.cipher || 'aes-256-gcm';
    if (ssPassEl) ssPassEl.value = raw.password || '';

    // VMess / VLESS / TUIC UUID
    const uuidEl = document.getElementById('edit-raw-uuid');
    const flowEl = document.getElementById('edit-raw-flow');
    const secEl = document.getElementById('edit-raw-security');
    if (uuidEl) uuidEl.value = raw.uuid || '';
    if (flowEl) flowEl.value = raw.flow || '';
    if (secEl) secEl.value = raw.security || 'auto';

    // Trojan / Hysteria2
    const genPassEl = document.getElementById('edit-raw-generic-pass');
    const sniEl = document.getElementById('edit-raw-sni');
    if (genPassEl) genPassEl.value = raw.password || raw.auth || '';
    const tlsObj = raw.tls && typeof raw.tls === 'object' ? raw.tls : null;
    if (sniEl) sniEl.value = raw.sni || (tlsObj && tlsObj.server_name) || raw.server_name || '';
}

async function handleParseEditRawLink() {
    const linkInput = document.getElementById('edit-raw-link-input');
    const msgEl = document.getElementById('edit-raw-link-msg');
    if (!linkInput) return;
    const link = linkInput.value.trim();
    if (!link) {
        if (msgEl) { msgEl.style.color = 'var(--danger)'; msgEl.textContent = '请先粘贴单链接文本'; }
        return;
    }
    if (msgEl) { msgEl.style.color = 'var(--fg)'; msgEl.textContent = '正在解析...'; }

    try {
        const r = await api('/api/subs/parse', {
            method: 'POST',
            body: JSON.stringify({ content: link })
        });
        const res = await r.json();
        const nodes = (res && res.nodes) || [];
        if (nodes.length === 0) {
            throw new Error('未识别到有效节点链接');
        }
        const parsed = nodes[0];
        const raw = parsed.rawConfig || {};

        // 填入协议（归一化 ss/socks/https 别名，避免 select 失配变空）
        const protoEl = document.getElementById('edit-raw-protocol');
        const normalizedProto = normalizeEditProto(parsed.protocol || 'socks5');
        if (protoEl) {
            protoEl.value = normalizedProto;
        }
        // 如果备注名称还是默认值或者用户想更新，可更新节点名称
        const nameEl = document.getElementById('edit-node-name');
        if (nameEl && parsed.name && (!nameEl.value || nameEl.value.startsWith('Imported-Node-'))) {
            nameEl.value = parsed.name;
        }

        fillEditRawFieldsFromConfig(normalizedProto, raw);

        // 刷新 JSON
        const jsonEl = document.getElementById('edit-raw-json');
        if (jsonEl) jsonEl.value = JSON.stringify(raw, null, 2);

        handleEditRawProtoChange();

        if (msgEl) {
            msgEl.style.color = 'var(--success)';
            msgEl.textContent = `成功解析 [${parsed.protocol}] 节点配置并已填入下方！`;
        }
    } catch (e) {
        if (msgEl) {
            msgEl.style.color = 'var(--danger)';
            msgEl.textContent = '解析失败: ' + e.message;
        }
    }
}

function openEditNodeModal(id) {
    const node = nodeState.find(n => n.id === id);
    if (!node) return;
    editingNodeId = id;

    const nameEl = document.getElementById('edit-node-name');
    const groupEl = document.getElementById('edit-node-group');
    const portEl = document.getElementById('edit-node-port');
    const userEl = document.getElementById('edit-node-auth-user');
    const passEl = document.getElementById('edit-node-auth-pass');
    const entryEl = document.getElementById('edit-node-entry');
    const ssPassEl = document.getElementById('edit-node-sspass');

    if (nameEl) nameEl.value = node.name || '';
    if (groupEl) groupEl.value = node.group || '';
    if (portEl) portEl.value = node.port || '';
    if (userEl) userEl.value = node.authUser || '';
    if (passEl) passEl.value = node.authPass || '';
    if (entryEl) entryEl.value = node.entryProto || 'mixed';
    if (ssPassEl) ssPassEl.value = node.ssPass || '';

    // 原始节点配置初始化（归一化 ss/socks/https 别名，避免 select 匹配不到选项导致保存成空协议）
    const raw = (node.rawConfig && typeof node.rawConfig === 'object') ? node.rawConfig : {};
    const protoEl = document.getElementById('edit-raw-protocol');
    const proto = normalizeEditProto(node.protocol || raw.type || 'socks5');
    if (protoEl) protoEl.value = proto;

    fillEditRawFieldsFromConfig(proto, raw);

    const jsonEl = document.getElementById('edit-raw-json');
    if (jsonEl) {
        try {
            jsonEl.value = JSON.stringify(raw, null, 2);
        } catch (_) {
            jsonEl.value = '{}';
        }
    }

    const linkBar = document.getElementById('edit-raw-link-bar');
    if (linkBar) linkBar.style.display = 'none';
    const linkMsg = document.getElementById('edit-raw-link-msg');
    if (linkMsg) linkMsg.textContent = '';
    const errEl = document.getElementById('edit-node-error');
    if (errEl) errEl.textContent = '';

    handleEditRawProtoChange();

    // 协议/端口静态信息行（旧版 edit-node-sub）
    const subEl = document.getElementById('edit-node-sub');
    if (subEl) subEl.textContent = `内部中转端口: ${node.port}${node.subName ? ' | 所属订阅: ' + node.subName : ''}`;
    toggleEditEntryPassField();

    openModal('edit-modal');
}

// ---------- 对话框 ss 密码框显隐联动（旧版 toggle*PassField 移植） ----------

function toggleImportPassField() {
    // 按打开的表单判断：modal 打开时读 modal select，否则读页面 select
    const modalEl = document.getElementById('import-modal');
    const modalOpen = modalEl && modalEl.classList.contains('active');
    const selectId = modalOpen ? 'modal-import-entry-proto' : 'import-entry-proto';
    const groupId = modalOpen ? 'modal-import-pass-group' : 'import-pass-group';
    const sel = document.getElementById(selectId);
    const el = document.getElementById(groupId);
    if (sel && el) el.style.display = sel.value === 'ss' ? 'block' : 'none';
}

function toggleConvertPassField() {
    const dir = document.getElementById('convert-direction');
    const el = document.getElementById('convert-pass-group');
    if (dir && el) el.style.display = dir.value === 'ss' ? 'block' : 'none';
}

function toggleEditEntryPassField() {
    const proto = document.getElementById('edit-node-entry');
    const el = document.getElementById('edit-node-sspass-group');
    if (proto && el) el.style.display = proto.value === 'ss' ? 'block' : 'none';
}

/** 转换弹窗打开时动态更新 scope 提示（旧版 openConvertEntryDialog） */
function openConvertEntryModal() {
    const hint = document.getElementById('convert-scope-hint');
    if (hint) {
        hint.textContent = selectedNodeIds.size > 0
            ? `转换范围: 当前选中的 ${selectedNodeIds.size} 个节点`
            : '转换范围: 全部节点';
    }
    toggleConvertPassField();
    const errEl = document.getElementById('convert-error');
    if (errEl) errEl.textContent = '';
    openModal('convert-entry-modal');
}

// ---------- 批量编辑分组 ----------

function openBatchGroupModal() {
    const hint = document.getElementById('batch-group-hint');
    if (hint) {
        hint.textContent = selectedNodeIds.size > 0
            ? `将修改选中的 ${selectedNodeIds.size} 个节点分组`
            : '未选中节点，请先在列表勾选要修改的节点';
    }
    // datalist 补全：已有分组（含默认分组）
    const options = document.getElementById('batch-group-options');
    if (options) {
        const groups = new Set(nodeState.map(n => n.group || '默认分组'));
        options.innerHTML = [...groups].map(g => `<option value="${escapeHtml(g)}"></option>`).join('');
    }
    const errEl = document.getElementById('batch-group-error');
    if (errEl) errEl.textContent = '';
    const input = document.getElementById('batch-group-input');
    if (input) input.value = '';
    openModal('batch-group-modal');
    if (input) input.focus();
}

async function handleBatchGroup() {
    if (selectedNodeIds.size === 0) {
        const errEl = document.getElementById('batch-group-error');
        if (errEl) errEl.textContent = '请先勾选要修改的节点';
        return;
    }
    const input = document.getElementById('batch-group-input');
    const group = (input ? input.value : '').trim();
    if (!group) {
        const errEl = document.getElementById('batch-group-error');
        if (errEl) errEl.textContent = '请输入目标分组';
        return;
    }
    const ids = Array.from(selectedNodeIds);
    const btn = document.querySelector('#batch-group-modal .btn-primary');
    if (btn) { btn.disabled = true; btn.textContent = '应用中...'; }
    try {
        const r = await api('/api/nodes/batch-group', {
            method: 'POST',
            body: JSON.stringify({ ids, group })
        });
        const data = await r.json().catch(() => ({}));
        const updated = (data && data.updated) || 0;
        // 分组是节点属性：本地重载节点（分组影响 relay 轮询池，后端已重建配置）
        selectedNodeIds.clear();
        closeModal('batch-group-modal', true);   // 提交成功后代码主动关闭
        await loadNodes();
        updateGroupFilterOptions();
        renderDashRelayStatus();
        if (data && data.configApplied === false) {
            const warnMsg = `已将 ${updated} 个节点分组改为 [${group}]，但配置未生效：${data.configMessage || '请查看系统日志'}`;
            addLog('WARN', warnMsg);
            showToast(warnMsg, 'warn', 5000);
        } else {
            addLog('SUCCESS', `已将 ${updated} 个节点分组改为 [${group}]`);
        }
    } catch (e) {
        const errEl = document.getElementById('batch-group-error');
        if (errEl) errEl.textContent = '操作失败: ' + e.message;
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = '应用分组'; }
    }
}

async function handleSaveNodeEdit() {
    if (!editingNodeId) return;
    const node = nodeState.find(n => n.id === editingNodeId);
    const errEl = document.getElementById('edit-node-error');
    if (errEl) errEl.textContent = '';

    // 本地中转参数
    const name = document.getElementById('edit-node-name').value.trim();
    const group = document.getElementById('edit-node-group').value.trim();
    const port = parseInt(document.getElementById('edit-node-port').value, 10);
    const authUser = document.getElementById('edit-node-auth-user').value.trim();
    const authPass = document.getElementById('edit-node-auth-pass').value.trim();
    const entryProto = document.getElementById('edit-node-entry').value;
    const ssPass = document.getElementById('edit-node-sspass').value.trim();

    if (!name) {
        if (errEl) errEl.textContent = '节点备注名称不能为空';
        return;
    }
    if (isNaN(port) || port < 1 || port > 65535) {
        if (errEl) errEl.textContent = '本地中转端口必须在 1-65535 之间';
        return;
    }

    // 原始上游节点参数
    const rawProto = normalizeEditProto(document.getElementById('edit-raw-protocol').value);
    const rawServer = document.getElementById('edit-raw-server').value.trim();
    const rawPortVal = document.getElementById('edit-raw-port').value.trim();
    const rawPort = parseInt(rawPortVal, 10);

    if (!rawProto) {
        if (errEl) errEl.textContent = '请选择有效的原始节点协议';
        return;
    }

    if (!rawServer) {
        if (errEl) errEl.textContent = '原始服务器地址不能为空 (IP 或域名)';
        return;
    }
    if (isNaN(rawPort) || rawPort < 1 || rawPort > 65535) {
        if (errEl) errEl.textContent = '原始服务器端口必须在 1-65535 之间';
        return;
    }

    // 从 JSON 框或原 rawConfig 获取基础对象
    let rawConfigPatch = {};
    const jsonStr = (document.getElementById('edit-raw-json') ? document.getElementById('edit-raw-json').value : '').trim();
    if (jsonStr) {
        try {
            const parsedJson = JSON.parse(jsonStr);
            if (parsedJson && typeof parsedJson === 'object' && !Array.isArray(parsedJson)) {
                rawConfigPatch = { ...parsedJson };
            }
        } catch (e) {
            if (errEl) errEl.textContent = '高级 JSON 格式错误: ' + e.message;
            return;
        }
    } else if (node && node.rawConfig) {
        rawConfigPatch = { ...node.rawConfig };
    }

    // 表单字段优先级高于手动 JSON
    rawConfigPatch.server = rawServer;
    rawConfigPatch.server_port = rawPort;
    // 编辑过上游字段后清空旧的 rawConfig.uri（显式置空串覆盖后端浅合并），
    // 确保「导出原始链接」根据最新配置重构，不再导出过期链接。
    rawConfigPatch.uri = '';
    // 清理可能导致冲突的别名
    if ('address' in rawConfigPatch && rawConfigPatch.address !== rawServer) rawConfigPatch.address = rawServer;
    if ('port' in rawConfigPatch && rawConfigPatch.port !== rawPort) rawConfigPatch.port = rawPort;

    const p = rawProto.toLowerCase();
    if (p === 'socks5' || p === 'http') {
        const u = document.getElementById('edit-raw-user').value.trim();
        const pw = document.getElementById('edit-raw-pass').value.trim();
        rawConfigPatch.username = u;
        rawConfigPatch.password = pw;
    } else if (p === 'shadowsocks') {
        const m = document.getElementById('edit-raw-ss-method').value.trim();
        const pw = document.getElementById('edit-raw-ss-pass').value.trim();
        if (m) rawConfigPatch.method = m;
        if (pw) rawConfigPatch.password = pw;
    } else if (p === 'vmess') {
        const uuid = document.getElementById('edit-raw-uuid').value.trim();
        const sec = document.getElementById('edit-raw-security').value.trim();
        if (uuid) rawConfigPatch.uuid = uuid;
        if (sec) rawConfigPatch.security = sec;
    } else if (p === 'vless') {
        const uuid = document.getElementById('edit-raw-uuid').value.trim();
        const flow = document.getElementById('edit-raw-flow').value.trim();
        if (uuid) rawConfigPatch.uuid = uuid;
        rawConfigPatch.flow = flow;
    } else if (p === 'trojan') {
        const pw = document.getElementById('edit-raw-generic-pass').value.trim();
        const sni = document.getElementById('edit-raw-sni').value.trim();
        if (pw) rawConfigPatch.password = pw;
        if (sni) {
            rawConfigPatch.sni = sni;
            if (!rawConfigPatch.tls || typeof rawConfigPatch.tls !== 'object') {
                rawConfigPatch.tls = { enabled: true, server_name: sni, insecure: true };
            } else {
                rawConfigPatch.tls.server_name = sni;
            }
        }
    } else if (p === 'hysteria2') {
        const pw = document.getElementById('edit-raw-generic-pass').value.trim();
        const sni = document.getElementById('edit-raw-sni').value.trim();
        if (pw) { rawConfigPatch.password = pw; rawConfigPatch.auth = pw; }
        if (sni) {
            rawConfigPatch.sni = sni;
            if (!rawConfigPatch.tls || typeof rawConfigPatch.tls !== 'object') {
                rawConfigPatch.tls = { enabled: true, server_name: sni };
            } else {
                rawConfigPatch.tls.server_name = sni;
            }
        }
    } else if (p === 'tuic') {
        const uuid = document.getElementById('edit-raw-uuid').value.trim();
        const pw = document.getElementById('edit-raw-generic-pass').value.trim();
        const sni = document.getElementById('edit-raw-sni').value.trim();
        if (uuid) rawConfigPatch.uuid = uuid;
        rawConfigPatch.password = pw;
        if (sni) {
            rawConfigPatch.sni = sni;
            if (!rawConfigPatch.tls || typeof rawConfigPatch.tls !== 'object') {
                rawConfigPatch.tls = { enabled: true, server_name: sni };
            } else {
                rawConfigPatch.tls.server_name = sni;
            }
        }
    }

    try {
        await api(`/api/nodes/${editingNodeId}`, {
            method: 'PATCH',
            body: JSON.stringify({
                name,
                group,
                port,
                authUser,
                authPass,
                entryProto,
                protocol: rawProto,
                rawConfig: rawConfigPatch,
                ...(ssPass ? { ssPass } : {})
            })
        });
        closeModal('edit-modal', true);   // 提交成功后代码主动关闭
        addLog('SUCCESS', `修改节点 [${name}] 成功（上游: ${rawProto}://${rawServer}:${rawPort}）`);
        await loadNodes();
        await applyConfigSilent();
    } catch (e) {
        if (errEl) errEl.textContent = e.message;
    }
}

async function toggleNodeEnable(id) {
    const node = nodeState.find(n => n.id === id);
    if (!node) return;
    // 停用写 disabled（后端从配置/轮询池剔除的真实语义），offline 只是探活结果态。
    // disabledAuto=false 标记手动停用：自动复活循环只捞探活自动停用的节点，不打扰手动停用
    const enabling = node.status === 'disabled';
    const newStatus = enabling ? 'offline' : 'disabled';
    try {
        await api(`/api/nodes/${id}`, {
            method: 'PATCH',
            body: JSON.stringify({ status: newStatus, disabledAuto: false, ...(enabling ? { consecutiveFails: 0 } : {}) })
        });
        addLog('INFO', `切换节点状态: ${node.name} -> ${newStatus}`);
        await loadNodes();
        await applyConfigSilent();
    } catch (e) {
        addLog('ERROR', '更新节点状态失败: ' + e.message);
    }
}

let batchStatusRunning = false;
async function setNodesEnabled(ids, enabled) {
    if (batchStatusRunning || ids.length === 0) return;
    batchStatusRunning = true;
    let succeeded = 0, failed = 0;
    try {
        for (const id of ids) {
            try {
                await api(`/api/nodes/${id}`, {
                    method: 'PATCH',
                    body: JSON.stringify({ status: enabled ? 'offline' : 'disabled', disabledAuto: false,
                        ...(enabled ? { consecutiveFails: 0 } : {}) })
                });
                succeeded++;
            } catch (e) {
                failed++;
                addLog('ERROR', `节点 ${id} ${enabled ? '启用' : '停用'}失败: ${e.message}`);
            }
        }
        addLog(failed ? 'WARN' : 'SUCCESS', `${enabled ? '启用' : '停用'}完成：成功 ${succeeded} 个，失败 ${failed} 个`);
        if (succeeded > 0) await applyConfigSilent();
        await loadNodes();
    } finally {
        batchStatusRunning = false;
    }
}

async function enableSelectedNodes() {
    if (selectedNodeIds.size === 0) { showToast('请先勾选要启用的节点', 'warn'); return; }
    await setNodesEnabled(Array.from(selectedNodeIds), true);
}

async function enableAllDisabledNodes() {
    const ids = nodeState.filter(n => n.status === 'disabled').map(n => n.id);
    if (!ids.length) { showToast('没有待启用的停用节点'); return; }
    await setNodesEnabled(ids, true);
}

async function disableSelectedNodes() {
    if (selectedNodeIds.size === 0) { showToast('请先勾选要停用的节点', 'warn'); return; }
    // 危险操作二次确认：停用会让节点退出配置，正在用的连接会断
    if (!await auraConfirm(`确定停用选中的 ${selectedNodeIds.size} 个节点？停用后这些节点不再出现在配置中，现有连接会断开。`)) return;
    await setNodesEnabled(Array.from(selectedNodeIds), false);
}

async function deleteSingleNode(id) {
    if (!await auraConfirm('确定删除该节点？')) return;
    try {
        await api(`/api/nodes/${id}`, { method: 'DELETE' });
        selectedNodeIds.delete(id);
        addLog('SUCCESS', '节点删除成功');
        await loadNodes();
        await applyConfigSilent();
    } catch (e) {
        addLog('ERROR', '删除节点失败: ' + e.message);
    }
}

async function deleteSelectedNodes() {
    if (selectedNodeIds.size === 0) {
        showToast('请先选择要删除的节点', 'warn');
        return;
    }
    if (!await auraConfirm(`确定删除选中的 ${selectedNodeIds.size} 个节点？`)) return;
    try {
        const idsArray = Array.from(selectedNodeIds);
        await api('/api/nodes/delete-batch', {
            method: 'POST',
            body: JSON.stringify({ ids: idsArray })
        });
        selectedNodeIds.clear();
        addLog('SUCCESS', `批量删除 ${idsArray.length} 个节点成功`);
        await loadNodes();
        await applyConfigSilent();
    } catch (e) {
        addLog('ERROR', '批量删除节点失败: ' + e.message);
    }
}

async function renameGroup() {
    const oldName = await auraPrompt('请输入要重命名的原分组名:');
    if (!oldName) return;
    const newName = await auraPrompt(`将分组 [${oldName}] 重命名为:`);
    if (!newName) return;
    try {
        const r = await api('/api/groups/rename', {
            method: 'POST',
            body: JSON.stringify({ oldName, newName })
        });
        const data = await r.json().catch(() => ({}));
        if (data && data.configApplied === false) {
            const warnMsg = `分组重命名成功: ${oldName} -> ${newName}，但配置未生效：${data.configMessage || '请查看系统日志'}`;
            addLog('WARN', warnMsg);
            showToast(warnMsg, 'warn', 5000);
        } else {
            addLog('SUCCESS', `分组重命名成功: ${oldName} -> ${newName}`);
        }
        await loadNodes();
    } catch (e) {
        showToast('分组重命名出错: ' + e.message, 'error');
    }
}

async function reassignAllPorts() {
    const startPortStr = await auraPrompt('请输入重新编排的起始端口 (默认 52001):', '52001');
    if (!startPortStr) return;
    let startPort = parseInt(startPortStr) || 52001;

    addLog('INFO', `重新编排所有节点端口，起始端口: ${startPort}...`);
    const usedPorts = new Set();
    let failed = 0;
    for (let i = 0; i < nodeState.length; i++) {
        const n = nodeState[i];
        // 冲突跳过：起始端口撞上保留段/已分配端口时向后找空闲端口（后端也会拒绝冲突）
        let port = startPort + i;
        while (usedPorts.has(port) || port < 1024) port++;
        usedPorts.add(port);
        try {
            await api(`/api/nodes/${n.id}/port`, {
                method: 'PUT',
                body: JSON.stringify({ port: port })
            });
        } catch (e) { failed++; }
    }
    addLog(failed ? 'WARN' : 'SUCCESS', failed ? `端口编排完成，${failed} 个节点失败` : '端口编排完成');
    await loadNodes();
    await applyConfigSilent();
}

/** 按入口协议导出单个节点的链接（ss 入口 → ss://；mixed 入口 → socks5/http 按选择） */
function getExportHost() {
    return savedExportDomain || window.location.hostname || '127.0.0.1';
}

function exportLinkLines(node, vpsIp, protoSel) {
    const lines = [];
    const host = vpsIp.includes(':') && !vpsIp.startsWith('[') ? `[${vpsIp}]` : vpsIp;
    if ((node.entryProto || 'mixed') === 'ss') {
        if (protoSel === 'socks5' || protoSel === 'http') return lines;
        const pass = node.ssPass || node.authPass || 'relaypass';
        const bytes = new TextEncoder().encode('aes-256-gcm:' + pass);
        const userinfo = btoa(Array.from(bytes, b => String.fromCharCode(b)).join('')).replace(/=/g, '');
        lines.push(`ss://${userinfo}@${host}:${node.port}#${encodeURIComponent(node.name || 'ss')}`);
        return lines;
    }
    if (protoSel === 'ss') return lines;
    const base = `${encodeURIComponent(node.authUser || 'user')}:${encodeURIComponent(node.authPass || 'pass')}@${host}:${node.port}`;
    if (protoSel !== 'http') lines.push(`socks5://${base}`);
    if (protoSel !== 'socks5') lines.push(`http://${base}`);
    return lines;
}

/** 安全 base64 编码（支持 UTF-8 字符） */
function safeBtoa(str) {
    try {
        const bytes = new TextEncoder().encode(str);
        return btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''));
    } catch (_) {
        return '';
    }
}

/** 从 rawConfig 重建原始节点链接（uri 缺失时的反序列化降级） */
function reconstructOriginalUri(node) {
    if (!node) return null;
    const raw = (node.rawConfig && typeof node.rawConfig === 'object') ? node.rawConfig : {};
    const host = (raw.server || raw.address || '').trim();
    const port = parseInt(raw.server_port || raw.port, 10);
    if (!host || !port || isNaN(port) || port <= 0 || port > 65535) {
        return null;
    }
    const proto = (node.protocol || raw.type || raw.protocol || '').toLowerCase();
    const name = (node.name || '').trim();
    const tag = name ? `#${encodeURIComponent(name)}` : '';
    const formattedHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;

    // 1. Shadowsocks (SIP002: ss://base64(method:password)@host:port#name)
    if (proto === 'shadowsocks' || proto === 'ss') {
        const method = (raw.method || raw.cipher || '').trim();
        const password = (raw.password || '').trim();
        if (!method || !password) return null;
        const userinfo = safeBtoa(`${method}:${password}`).replace(/=/g, '');
        return `ss://${userinfo}@${formattedHost}:${port}${tag}`;
    }

    // 2. VMess (vmess://base64(JSON))
    if (proto === 'vmess') {
        const uuid = (raw.uuid || raw.id || '').trim();
        if (!uuid) return null;
        const tlsObj = raw.tls && typeof raw.tls === 'object' ? raw.tls : null;
        const transport = raw.transport && typeof raw.transport === 'object' ? raw.transport : null;
        const tlsEnabled = (tlsObj && (tlsObj.enabled === true || tlsObj.enabled === 'true')) || !!raw.sni;
        const vmessData = {
            v: '2',
            ps: name,
            add: host,
            port: port,
            id: uuid,
            aid: parseInt(raw.alterId || raw.aid || 0, 10) || 0,
            scy: (raw.security || raw.method || 'auto').trim(),
            net: (transport && transport.type) || raw.network || 'tcp',
            type: (transport && transport.headerType) || 'none',
            host: (transport && transport.headers && transport.headers.Host) ||
                  (transport && transport.service_name) ||
                  (transport && Array.isArray(transport.host) ? transport.host[0] : (transport && transport.host)) || '',
            path: (transport && transport.path) || '',
            tls: tlsEnabled ? 'tls' : '',
            sni: (tlsObj && tlsObj.server_name) || raw.sni || '',
            alpn: (tlsObj && Array.isArray(tlsObj.alpn) ? tlsObj.alpn.join(',') : (tlsObj && tlsObj.alpn)) || '',
            fp: (tlsObj && tlsObj.utls && tlsObj.utls.fingerprint) || ''
        };
        return `vmess://${safeBtoa(JSON.stringify(vmessData))}`;
    }

    // 3. VLESS (vless://uuid@host:port?query#name)
    if (proto === 'vless') {
        const uuid = (raw.uuid || raw.id || '').trim();
        if (!uuid) return null;
        const params = [];
        params.push('encryption=none');
        const tlsObj = raw.tls && typeof raw.tls === 'object' ? raw.tls : null;
        const transport = raw.transport && typeof raw.transport === 'object' ? raw.transport : null;

        let security = 'none';
        if (tlsObj && tlsObj.reality && (tlsObj.reality.enabled === true || tlsObj.reality.public_key)) {
            security = 'reality';
        } else if (tlsObj && (tlsObj.enabled === true || tlsObj.enabled === 'true')) {
            security = 'tls';
        } else if (raw.security) {
            security = raw.security;
        }
        if (security && security !== 'none') {
            params.push(`security=${encodeURIComponent(security)}`);
        }
        if (security === 'reality') {
            const pbk = (tlsObj && tlsObj.reality && tlsObj.reality.public_key) || raw.pbk || '';
            const sid = (tlsObj && tlsObj.reality && tlsObj.reality.short_id) || raw.sid || '';
            if (pbk) params.push(`pbk=${encodeURIComponent(pbk)}`);
            if (sid) params.push(`sid=${encodeURIComponent(sid)}`);
        }
        const sni = (tlsObj && tlsObj.server_name) || raw.sni || '';
        if (sni) params.push(`sni=${encodeURIComponent(sni)}`);
        const fp = (tlsObj && tlsObj.utls && tlsObj.utls.fingerprint) || raw.fp || (security === 'reality' ? 'chrome' : '');
        if (fp) params.push(`fp=${encodeURIComponent(fp)}`);
        const alpn = (tlsObj && Array.isArray(tlsObj.alpn) ? tlsObj.alpn.join(',') : (tlsObj && tlsObj.alpn)) || '';
        if (alpn) params.push(`alpn=${encodeURIComponent(alpn)}`);
        if (tlsObj && (tlsObj.insecure === true || tlsObj.insecure === 'true')) {
            params.push('insecure=1');
        }
        if (raw.flow) {
            params.push(`flow=${encodeURIComponent(raw.flow)}`);
        }
        const transportType = (transport && transport.type) || 'tcp';
        if (transportType && transportType !== 'tcp') {
            params.push(`type=${encodeURIComponent(transportType)}`);
        }
        if (transport && transport.headerType) {
            params.push(`headerType=${encodeURIComponent(transport.headerType)}`);
        }
        if (transport && transport.path) {
            params.push(`path=${encodeURIComponent(transport.path)}`);
        }
        const transportHost = (transport && transport.headers && transport.headers.Host) ||
                              (transport && Array.isArray(transport.host) ? transport.host[0] : (transport && transport.host)) || '';
        if (transportHost) {
            params.push(`host=${encodeURIComponent(transportHost)}`);
        }
        if (transport && transport.service_name) {
            params.push(`serviceName=${encodeURIComponent(transport.service_name)}`);
        }
        const qs = params.length > 0 ? `?${params.join('&')}` : '';
        return `vless://${encodeURIComponent(uuid)}@${formattedHost}:${port}${qs}${tag}`;
    }

    // 4. Trojan (trojan://password@host:port?query#name)
    if (proto === 'trojan') {
        const password = (raw.password || '').trim();
        if (!password) return null;
        const params = [];
        const tlsObj = raw.tls && typeof raw.tls === 'object' ? raw.tls : null;
        const transport = raw.transport && typeof raw.transport === 'object' ? raw.transport : null;
        const sni = (tlsObj && tlsObj.server_name) || raw.sni || '';
        if (sni) params.push(`sni=${encodeURIComponent(sni)}`);
        const alpn = (tlsObj && Array.isArray(tlsObj.alpn) ? tlsObj.alpn.join(',') : (tlsObj && tlsObj.alpn)) || '';
        if (alpn) params.push(`alpn=${encodeURIComponent(alpn)}`);
        const fp = (tlsObj && tlsObj.utls && tlsObj.utls.fingerprint) || '';
        if (fp) params.push(`fp=${encodeURIComponent(fp)}`);
        if (tlsObj && (tlsObj.insecure === true || tlsObj.insecure === 'true')) {
            params.push('allowInsecure=1');
        }
        const transportType = (transport && transport.type) || '';
        if (transportType && transportType !== 'tcp') {
            params.push(`type=${encodeURIComponent(transportType)}`);
        }
        if (transport && transport.path) {
            params.push(`path=${encodeURIComponent(transport.path)}`);
        }
        const transportHost = (transport && transport.headers && transport.headers.Host) ||
                              (transport && Array.isArray(transport.host) ? transport.host[0] : (transport && transport.host)) || '';
        if (transportHost) {
            params.push(`host=${encodeURIComponent(transportHost)}`);
        }
        if (transport && transport.service_name) {
            params.push(`serviceName=${encodeURIComponent(transport.service_name)}`);
        }
        const qs = params.length > 0 ? `?${params.join('&')}` : '';
        return `trojan://${encodeURIComponent(password)}@${formattedHost}:${port}${qs}${tag}`;
    }

    // 5. Hysteria2 (hysteria2://password@host:port?query#name)
    if (proto === 'hysteria2' || proto === 'hy2') {
        const password = (raw.password || raw.auth || '').trim();
        if (!password) return null;
        const params = [];
        const sni = (raw.sni || (raw.tls && raw.tls.server_name) || '').trim();
        if (sni) params.push(`sni=${encodeURIComponent(sni)}`);
        if (raw.insecure || (raw.tls && raw.tls.insecure)) {
            params.push('insecure=1');
        }
        if (raw.obfs) {
            params.push(`obfs=${encodeURIComponent(raw.obfs)}`);
        }
        const obfsPassword = raw.obfsPassword || raw['obfs-password'];
        if (obfsPassword) {
            params.push(`obfs-password=${encodeURIComponent(obfsPassword)}`);
        }
        const qs = params.length > 0 ? `?${params.join('&')}` : '';
        return `hysteria2://${encodeURIComponent(password)}@${formattedHost}:${port}${qs}${tag}`;
    }

    // 6. TUIC (tuic://uuid:password@host:port?query#name)
    if (proto === 'tuic') {
        const uuid = (raw.uuid || '').trim();
        const password = (raw.password || '').trim();
        if (!uuid) return null;
        const params = [];
        const sni = (raw.sni || (raw.tls && raw.tls.server_name) || '').trim();
        if (sni) params.push(`sni=${encodeURIComponent(sni)}`);
        const qs = params.length > 0 ? `?${params.join('&')}` : '';
        return `tuic://${encodeURIComponent(uuid)}:${encodeURIComponent(password)}@${formattedHost}:${port}${qs}${tag}`;
    }

    // 7. SSR (ssr://base64(host:port:protocol:method:obfs:base64(password)/?params))
    if (proto === 'ssr') {
        const password = (raw.password || '').trim();
        if (!password) return null;
        const ssrProtocol = raw.protocol || 'origin';
        const ssrMethod = raw.method || raw.cipher || 'aes-256-cfb';
        const ssrObfs = raw.obfs || 'plain';
        const b64pass = safeBtoa(password).replace(/=/g, '');
        const remarksParam = name ? `remarks=${safeBtoa(name).replace(/=/g, '')}` : '';
        const body = `${host}:${port}:${ssrProtocol}:${ssrMethod}:${ssrObfs}:${b64pass}${remarksParam ? '/?' + remarksParam : ''}`;
        return `ssr://${safeBtoa(body).replace(/=/g, '')}`;
    }

    // 8. SOCKS5 / HTTP (proto://[user:pass@]host:port#name)
    if (proto === 'socks5' || proto === 'socks' || proto === 'http' || proto === 'https') {
        const scheme = (proto === 'http' || proto === 'https') ? 'http' : 'socks5';
        const username = (raw.username || raw.user || '').trim();
        const password = (raw.password || raw.pass || '').trim();
        const auth = username ? `${encodeURIComponent(username)}:${encodeURIComponent(password)}@` : '';
        return `${scheme}://${auth}${formattedHost}:${port}${tag}`;
    }

    return null;
}

/** 提示跳过的无法重建原始链接的节点数量 */
function updateExportSkipHint(skippedCount, exportType) {
    const hintEl = document.getElementById('export-skip-hint');
    if (!hintEl) return;
    if (exportType === 'original' && skippedCount > 0) {
        hintEl.textContent = `${skippedCount} 个节点无可用原始链接，已跳过`;
        hintEl.style.display = 'block';
    } else {
        hintEl.textContent = '';
        hintEl.style.display = 'none';
    }
}

/** 按导出类型取节点链接行：converted=本机转换后入口，original=原始链接 */
function exportNodeLines(node, vpsIp, protoSel, exportType) {
    if (exportType === 'original') {
        const uri = node.rawConfig && node.rawConfig.uri;
        if (uri) {
            // 原始链接原样透出，但消毒换行符——否则节点名/URI 内嵌 \n 会截断导出行
            return [uri.replace(/[\r\n]+/g, ' ')];
        }
        const reconstructed = reconstructOriginalUri(node);
        if (reconstructed) {
            return [reconstructed.replace(/[\r\n]+/g, ' ')];
        }
        return [];
    }
    return exportLinkLines(node, vpsIp, protoSel);
}

function buildNodeExportText(nodes, vpsIp, protoSel, exportType) {
    const lines = [];
    let skippedCount = 0;
    nodes.forEach(n => {
        const uriLines = exportNodeLines(n, vpsIp, protoSel, exportType);
        if (uriLines.length === 0) {
            skippedCount++;
            return;
        }
        lines.push(`# 节点: ${(n.name || '').replace(/[\r\n]+/g, ' ')} | 协议: ${n.protocol} | 分组: ${(n.group || '').replace(/[\r\n]+/g, ' ')}${exportType === 'original' ? ' | 原始链接' : ''}`);
        lines.push(...uriLines);
        lines.push('');
    });
    if (exportType === 'original' && lines.length > 0) {
        lines.unshift('# 原始节点链接导出\n');
    }
    updateExportSkipHint(skippedCount, exportType);
    return lines.join('\n');
}

/** 导出页：按分组/类型/协议生成全部节点导出文本 */
function generateExportText() {
    const groupSel = document.getElementById('export-group-select')?.value || 'ALL';
    const protoSel = document.getElementById('export-proto-select')?.value || 'both';
    const exportType = document.getElementById('export-type-select')?.value || 'converted';
    const nodesToExport = nodeState.filter(n => groupSel === 'ALL' || n.group === groupSel);
    const exportArea = document.getElementById('export-text-area');
    if (exportArea) exportArea.value = buildNodeExportText(nodesToExport, getExportHost(), protoSel, exportType);
}

/** 复制导出区内容到剪贴板 */
async function copyExportText() {
    const exportArea = document.getElementById('export-text-area');
    if (!exportArea || !exportArea.value) generateExportText();
    if (exportArea && exportArea.value) return copyToClipboard(exportArea.value);
}

async function exportSelectedNodes() {
    const targetNodes = selectedNodeIds.size > 0
        ? nodeState.filter(n => selectedNodeIds.has(n.id))
        : nodeState;
    const exportArea = document.getElementById('export-text-area');
    if (!exportArea) return;
    const protoSel = document.getElementById('export-proto-select')?.value || 'both';
    const exportType = document.getElementById('export-type-select')?.value || 'converted';
    exportArea.value = buildNodeExportText(targetNodes, getExportHost(), protoSel, exportType);
    const exportNav = document.querySelector('.nav-item[data-target="export"]');
    if (exportNav) exportNav.click();
}

// Batch Import & Convert Entry
async function handleBatchImport() {
    // 兼容两套表单：modal（import-modal，工具栏按钮打开）优先，回退页面内联表单。
    // 关键1：modal 元素常驻 DOM（.active 控制显隐），未打开时其输入框是上次残留/默认值，
    //   必须只在 modal 真正打开（.active）时优先取它，否则会吞掉页面内联表单的用户输入。
    // 关键2：modal 打开时只用 modal 的值（清空即空值，不混用页面残留）——空值由下游
    //   兜底（group→默认分组、entryProto→mixed、text 空→触发"请粘贴"校验），语义干净。
    const modalOpen = () => {
        const m = document.getElementById('import-modal');
        return !!m && m.classList.contains('active');
    };
    const pick = (modalId, pageId) => {
        if (modalOpen()) {
            const m = document.getElementById(modalId);
            if (m && m.value !== undefined) return m.value;
        }
        const p = document.getElementById(pageId);
        return p ? p.value : '';
    };
    const text = pick('modal-import-text', 'import-text').trim();
    const startPortVal = pick('modal-import-start-port', 'import-start-port');
    const group = pick('modal-import-group', 'import-group').trim() || '默认分组';
    const entryProto = pick('modal-import-entry-proto', 'import-entry-proto') || 'mixed';
    const ssPass = pick('modal-import-ss-pass', 'import-ss-pass').trim();
    const authUser = pick('modal-import-auth-user', 'import-auth-user').trim();
    const authPass = pick('modal-import-auth-pass', 'import-auth-pass').trim();
    const subSource = document.getElementById('sub-source') ? document.getElementById('sub-source').value : '';

    if (!text) {
        showToast('请粘贴节点订阅/单链接文本', 'warn');
        return;
    }

    // 导入中动画：对齐 modal 水墨黑金 UI（class 驱动）
    const showImporting = (label) => {
        let ov = document.getElementById('import-overlay');
        if (!ov) {
            ov = document.createElement('div');
            ov.id = 'import-overlay';
            ov.className = 'import-overlay';
            ov.innerHTML = `
                <div class="import-panel">
                    <div class="import-title">正在导入节点</div>
                    <div class="import-spinner"></div>
                    <div class="import-sub" id="import-overlay-text">${label}</div>
                </div>`;
            document.body.appendChild(ov);
        }
        const t = document.getElementById('import-overlay-text');
        if (t) t.textContent = label;
        requestAnimationFrame(() => ov.classList.add('active'));
    };
    const hideImporting = () => {
        const ov = document.getElementById('import-overlay');
        if (ov) ov.classList.remove('active');
    };

    // 导入结果弹层：成功/跳过/重复/失败（对齐 modal 水墨黑金 UI）
    const showImportResult = (opts) => {
        hideImporting();
        let rl = document.getElementById('import-result-overlay');
        if (!rl) {
            rl = document.createElement('div');
            rl.id = 'import-result-overlay';
            rl.className = 'import-overlay';
            rl.addEventListener('click', e => { if (e.target === rl) rl.classList.remove('active'); });
            document.body.appendChild(rl);
        }
        const rows = [
            ['成功导入', opts.created, 'var(--success)'],
            ['重复（已存在）', opts.duplicate, 'var(--fg)'],
            ['跳过（端口冲突/已删）', opts.skipped, 'var(--rock)'],
            ['失败（无法解析）', opts.failed, 'var(--danger)']
        ].filter(([, v]) => v > 0);
        rl.innerHTML = `
            <div class="import-panel">
                <div class="import-title">批量导入完成</div>
                <div class="import-rows">
                    ${rows.map(([label, v, color]) => `
                        <div class="import-row">
                            <span class="import-row-label">${label}</span>
                            <span class="import-row-val" style="color:${color};">${v}</span>
                        </div>`).join('') || '<div class="import-empty">无结果返回</div>'}
                </div>
                <button class="btn btn-primary" style="padding: 10px 28px;" onclick="document.getElementById('import-result-overlay').classList.remove('active')">知道了</button>
            </div>`;
        requestAnimationFrame(() => rl.classList.add('active'));
    };

    const lines = text.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
    let startPort = parseInt(startPortVal) || undefined;

    const preparedNodes = lines.map((line, idx) => {
        let name = `Imported-Node-${idx + 1}`;
        let proto = 'ss';
        if (line.startsWith('vmess://')) proto = 'vmess';
        else if (line.startsWith('vless://')) proto = 'vless';
        else if (line.startsWith('trojan://')) proto = 'trojan';
        else if (line.startsWith('socks5://')) proto = 'socks5';
        else if (line.startsWith('http://')) proto = 'http';

        const hashIdx = line.indexOf('#');
        if (hashIdx !== -1) {
            try { name = decodeURIComponent(line.slice(hashIdx + 1)); } catch (e) { name = line.slice(hashIdx + 1); }
        }

        return {
            name: name,
            protocol: proto,
            group: group,
            port: startPort ? startPort + idx : undefined,
            entryProto: entryProto,
            ssPass: ssPass || undefined,
            authUser: authUser || undefined,
            authPass: authPass || undefined,
            subId: subSource || undefined,
            rawConfig: { uri: line }
        };
    });

    showImporting(`正在导入 ${lines.length} 个节点…`);
    try {
        const r = await api('/api/nodes/batch', {
            method: 'POST',
            body: JSON.stringify({ nodes: preparedNodes })
        });
        const res = await r.json();
        closeModal('import-modal', true);   // 提交成功后代码主动关闭
        let msg = `成功批量导入 ${res.created || 0} 个节点`;
        if (res.skipped) msg += `，跳过 ${res.skipped} 个（重复/端口冲突/已删指纹）`;
        if (res.duplicate) msg += `，重复 ${res.duplicate} 个`;
        if (res.failed) msg += `，失败 ${res.failed} 个（无法解析）`;
        addLog('SUCCESS', msg);
        await loadNodes();
        await applyConfigSilent();
        // 明确结果弹层（failed 独立计数；skipped 中减去 duplicate 即为端口冲突/已删指纹类跳过）
        showImportResult({ created: res.created || 0, duplicate: res.duplicate || 0, failed: res.failed || 0, skipped: (res.skipped || 0) - (res.duplicate || 0) });
    } catch (e) {
        hideImporting();
        showToast('导入节点失败: ' + e.message, 'error', 5000);
    }
}

async function handleConvertEntry() {
    const direction = document.getElementById('convert-direction') ? document.getElementById('convert-direction').value : 'ss';
    const ssPass = document.getElementById('convert-ss-pass') ? document.getElementById('convert-ss-pass').value.trim() : '';

    const ids = selectedNodeIds.size > 0 ? Array.from(selectedNodeIds) : nodeState.map(n => n.id);

    try {
        const r = await api('/api/nodes/convert-entry', {
            method: 'POST',
            body: JSON.stringify({
                ids: ids,
                entryProto: direction,
                ssPass: ssPass || undefined
            })
        });
        const data = await r.json();
        closeModal('convert-entry-modal', true);   // 提交成功后代码主动关闭
        if (data && data.configApplied === false) {
            const warnMsg = `已批量转换 ${data.converted} 个节点入口协议为 ${direction}，但配置未生效：${data.configMessage || '请查看系统日志'}`;
            addLog('WARN', warnMsg);
            showToast(warnMsg, 'warn', 5000);
        } else {
            addLog('SUCCESS', `已批量转换 ${data.converted} 个节点入口协议为 ${direction}`);
        }
        await loadNodes();
    } catch (e) {
        const errEl = document.getElementById('convert-error');
        if (errEl) errEl.textContent = e.message;
    }
}

// Traffic Chart & SSE

// ── 仪表盘实时流量曲线（黑金风格 SVG）──
// 数据缓冲：最多 60 个采样点（60s 滚动窗口），每次 SSE 推送追加并重绘
window.__trafficSamples = [];
const TRAFFIC_CHART_MAX_POINTS = 60;
const TRAFFIC_CHART_W = 800;
const TRAFFIC_CHART_H = 180;

/** 追加一个采样点（up/down bps），超过窗口长度时丢弃最旧 */
function pushTrafficSample(up, down) {
    const arr = window.__trafficSamples;
    arr.push({ up: up || 0, down: down || 0, t: Date.now() });
    if (arr.length > TRAFFIC_CHART_MAX_POINTS) arr.shift();
}

// 图表最多每 2s 重建一次（SSE 每秒推送一条，每秒全量重写 svg.innerHTML 纯浪费）
const TRAFFIC_CHART_MIN_INTERVAL = 2000;
let __lastChartDrawAt = 0;

/** 绘制实时曲线：上行=金、下行=绿，双线 + 渐变填充 + 网格 + 当前值标注
 *  force=true 时跳过节流/可见性检查（切页、回前台需要立刻看到最新曲线） */
function drawTrafficChart(force) {
    const svg = document.getElementById('traffic-chart-svg');
    if (!svg) return;
    if (document.hidden) return;   // 后台标签页不重建
    const dashPage = document.getElementById('dashboard');
    if (dashPage && !dashPage.classList.contains('active') && !force) return;  // 当前不在仪表盘视图
    const now = Date.now();
    if (!force && __lastChartDrawAt && now - __lastChartDrawAt < TRAFFIC_CHART_MIN_INTERVAL) return;
    __lastChartDrawAt = now;
    const arr = window.__trafficSamples;
    if (arr.length < 2) {
        // 数据太少：画一条平滑的基线提示（黑金呼吸动效由 CSS 控制）
        svg.innerHTML = `<text x="${TRAFFIC_CHART_W / 2}" y="${TRAFFIC_CHART_H / 2}" text-anchor="middle" fill="rgba(200,184,154,0.35)" font-size="12" letter-spacing="2">等待实时流量数据…</text>`;
        return;
    }

    // 自适应 Y 轴最大值（取上下行最大值，保证曲线不裁切）
    let max = 1;
    arr.forEach(p => { if (p.up > max) max = p.up; if (p.down > max) max = p.down; });
    const padTop = 8, padBottom = 8;
    const plotH = TRAFFIC_CHART_H - padTop - padBottom;
    const step = TRAFFIC_CHART_W / (TRAFFIC_CHART_MAX_POINTS - 1);
    const xOf = i => i * step;
    const yOf = v => padTop + plotH - (v / max) * plotH;

    // 网格线（4 条水平参考线）
    let grid = '';
    for (let g = 1; g <= 4; g++) {
        const gy = padTop + plotH * (g / 5);
        const gv = (max * (5 - g) / 5);
        grid += `<line x1="0" y1="${gy.toFixed(1)}" x2="${TRAFFIC_CHART_W}" y2="${gy.toFixed(1)}" stroke="rgba(200,184,154,0.08)" stroke-width="1"/>`;
        grid += `<text x="${TRAFFIC_CHART_W - 4}" y="${(gy - 4).toFixed(1)}" text-anchor="end" fill="rgba(200,184,154,0.4)" font-size="8">${formatRate(gv).replace(' MB/s', 'M')}</text>`;
    }

    // 折线路径
    const lineFor = key => arr.map((p, i) => `${i === 0 ? 'M' : 'L'}${xOf(i).toFixed(1)},${yOf(p[key]).toFixed(1)}`).join(' ');
    // 渐变填充路径（闭合到底部）
    const areaFor = key => {
        const pts = arr.map((p, i) => `${xOf(i).toFixed(1)},${yOf(p[key]).toFixed(1)}`).join(' ');
        return `M${pts} L${xOf(arr.length - 1).toFixed(1)},${(padTop + plotH).toFixed(1)} L0,${(padTop + plotH).toFixed(1)} Z`;
    };

    // 当前值标注（右上角最新采样）
    const last = arr[arr.length - 1];

    svg.innerHTML = `
        <defs>
            <linearGradient id="chart-fill-up" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stop-color="rgba(200,184,154,0.35)"/>
                <stop offset="100%" stop-color="rgba(200,184,154,0.02)"/>
            </linearGradient>
            <linearGradient id="chart-fill-down" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stop-color="rgba(163,184,154,0.30)"/>
                <stop offset="100%" stop-color="rgba(163,184,154,0.02)"/>
            </linearGradient>
        </defs>
        ${grid}
        <path d="${areaFor('down')}" fill="url(#chart-fill-down)" opacity="0.8"/>
        <path d="${lineFor('down')}" fill="none" stroke="#a3b89a" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round" opacity="0.9"/>
        <path d="${areaFor('up')}" fill="url(#chart-fill-up)" opacity="0.8"/>
        <path d="${lineFor('up')}" fill="none" stroke="#c8b89a" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>
        <circle cx="${xOf(arr.length - 1).toFixed(1)}" cy="${yOf(last.up).toFixed(1)}" r="2.5" fill="#c8b89a"/>
        <circle cx="${xOf(arr.length - 1).toFixed(1)}" cy="${yOf(last.down).toFixed(1)}" r="2.5" fill="#a3b89a"/>
    `;
}

/** SSE 推送后刷新图表数据与文字 */
function updateTrafficChart(upRate, downRate) {
    pushTrafficSample(upRate, downRate);
    drawTrafficChart();
    const upEl = document.getElementById('chart-up-rate');
    const downEl = document.getElementById('chart-down-rate');
    if (upEl) upEl.textContent = formatRate(upRate);
    if (downEl) downEl.textContent = formatRate(downRate);
}

/** Traffic 页分组筛选变化：柱状图与下方表格必须同步过滤，否则出现「图变了表没变」 */
function onTrafficFilterChange() {
    renderTrafficChart();
    renderTrafficTable();
}

function renderTrafficChart() {
    const container = document.getElementById('traffic-chart-container');
    if (!container) return;
    const filterSelect = document.getElementById('traffic-filter');
    const selectedGroup = filterSelect ? filterSelect.value : 'ALL';
    const targetNodes = selectedGroup === 'ALL' ? nodeState : nodeState.filter(n => n.group === selectedGroup);
    if (targetNodes.length === 0) {
        container.innerHTML = `<div style="color: var(--rock); font-size: 11px; text-align: center; padding: 20px;">暂无节点流量数据</div>`;
        return;
    }
    let rows = Array.from(container.querySelectorAll('.traffic-bar-row'));
    if (rows.length !== targetNodes.length || rows.some((row, i) => row.dataset.id !== targetNodes[i].id)) {
        container.innerHTML = targetNodes.map(node => `
            <div class="traffic-bar-row" data-id="${escapeHtml(node.id)}">
                <div class="tb-label"></div>
                <div class="tb-track">
                    <div class="tb-fill-up" style="width: 0%; z-index: 2;"></div>
                    <div class="tb-fill-down" style="width: 0%; z-index: 1;"></div>
                </div>
                <div class="tb-value">
                    <span style="color: var(--rock)"></span>
                    <span style="color: var(--success)"></span>
                </div>
            </div>`).join('');
        rows = Array.from(container.querySelectorAll('.traffic-bar-row'));
    }
    const maxTotal = targetNodes.reduce((max, n) => Math.max(max, (n.upTraffic || 0) + (n.downTraffic || 0)), 1);
    targetNodes.forEach((node, i) => {
        const row = rows[i];
        const up = node.upTraffic || 0, down = node.downTraffic || 0;
        row.querySelector('.tb-label').textContent = node.name || 'Port ' + node.port;
        row.querySelector('.tb-fill-up').style.width = Math.min(100, up / maxTotal * 100) + '%';
        row.querySelector('.tb-fill-down').style.width = Math.min(100, (up + down) / maxTotal * 100) + '%';
        const values = row.querySelectorAll('.tb-value span');
        values[0].textContent = `↑ ${(up / (1024 * 1024)).toFixed(2)} MB`;
        values[1].textContent = `↓ ${(down / (1024 * 1024)).toFixed(2)} MB`;
    });
}

function renderTrafficTable() {
    const tbody = document.getElementById('traffic-tbody');
    if (!tbody) return;
    tbody.innerHTML = '';

    const filterSelect = document.getElementById('traffic-filter');
    const selectedGroup = filterSelect ? filterSelect.value : 'ALL';
    const targetNodes = selectedGroup === 'ALL' ? nodeState : nodeState.filter(n => n.group === selectedGroup);

    if (targetNodes.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding: 20px; color: var(--rock);">暂无流量记录</td></tr>`;
        return;
    }

    targetNodes.forEach(node => {
        const totalBytes = (node.upTraffic || 0) + (node.downTraffic || 0);
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td style="font-family: var(--font-mono);">${escapeHtml(node.port)}</td>
            <td><strong>${escapeHtml(node.name)}</strong></td>
            <td><span class="group-tag">${escapeHtml(node.group) || '默认分组'}</span></td>
            <td>${formatBytes(node.upTraffic || 0)}</td>
            <td>${formatBytes(node.downTraffic || 0)}</td>
            <td style="color: var(--rock); font-family: var(--font-mono);">${formatBytes(totalBytes)}</td>
            <td><button class="btn-action danger" onclick="resetNodeTraffic(${inlineJsArg(node.id)})">${L('RESET')}</button></td>
        `;
        tbody.appendChild(tr);
    });
}

async function resetNodeTraffic(id) {
    try {
        await api(`/api/nodes/${id}/traffic/reset`, { method: 'POST' });
        addLog('INFO', `复位节点 [ID: ${id}] 流量统计`);
        await loadNodes();
    } catch (e) {
        addLog('ERROR', '重置节点流量失败: ' + e.message);
    }
}

async function resetAllTraffic() {
    if (!await auraConfirm('确定重置全网所有节点的累计流量？')) return;
    try {
        await api('/api/traffic/reset', { method: 'POST' });
        addLog('SUCCESS', '所有节点流量数据已清空');
        await loadNodes();
    } catch (e) {
        addLog('ERROR', '重置全网流量失败: ' + e.message);
    }
}

function startTrafficSSE() {
    // 登出/401 后（token 清空）不建连接——否则 onerror 5s 定时器窗口内登出
    // 会发出一次无 token 的 401 SSE 请求（纯浪费）
    if (!authToken) return;
    if (sseReconnectTimer) { clearTimeout(sseReconnectTimer); sseReconnectTimer = null; }
    if (sseSource) { sseSource.close(); sseSource = null; }
    try {
        const url = `/api/stats/stream${authToken ? '?token=' + encodeURIComponent(authToken) : ''}`;
        const source = new EventSource(url);
        sseSource = source;
        source.onmessage = (e) => {
            try {
                const data = JSON.parse(e.data);
                if (data.type === 'traffic') {
                    const upRate = data.upRate ?? data.up ?? 0;
                    const downRate = data.downRate ?? data.down ?? 0;
                    const upEl = document.getElementById('dash-stat-up-rate');
                    const downEl = document.getElementById('dash-stat-down-rate');
                    const connectionsEl = document.getElementById('dash-stat-active-connections');
                    if (upEl) upEl.textContent = formatRate(upRate);
                    if (downEl) downEl.textContent = formatRate(downRate);
                    if (connectionsEl) connectionsEl.textContent = Number.isFinite(data.activeConnections)
                        ? String(Math.max(0, Math.floor(data.activeConnections))) : '--';
                    const totalSpeed = upRate + downRate;
                    if (totalSpeed > peakSpeedMbps) peakSpeedMbps = totalSpeed;

                    const totalSpeedEl = document.getElementById('dash-stat-total-speed');
                    if (totalSpeedEl) totalSpeedEl.innerHTML = `${formatRate(totalSpeed)}`;

                    // 实时曲线：每 1s 采样一次推送
                    updateTrafficChart(upRate, downRate);

                    const peakSpeedEl = document.getElementById('dash-stat-peak-speed');
                    if (peakSpeedEl) peakSpeedEl.innerHTML = `${formatRate(peakSpeedMbps)}`;

                    // 平均速率：滚动平均（最近 10 次采样），不再用瞬时 *0.8 假数据
                    window.__speedSamples = window.__speedSamples || [];
                    window.__speedSamples.push(totalSpeed);
                    if (window.__speedSamples.length > 10) window.__speedSamples.shift();
                    const avgSpeed = window.__speedSamples.reduce((a, b) => a + b, 0) / window.__speedSamples.length;
                    const avgSpeedEl = document.getElementById('dash-stat-avg-speed');
                    if (avgSpeedEl) avgSpeedEl.innerHTML = `${formatRate(avgSpeed)}`;

                    if (data.nodes && Array.isArray(data.nodes)) {
                        const nodesById = new Map(nodeState.map(node => [node.id, node]));
                        data.nodes.forEach(ns => {
                            const node = nodesById.get(ns.id);
                            if (node) {
                                node.upTraffic = ns.upTraffic;
                                node.downTraffic = ns.downTraffic;
                                node.status = ns.status;
                                node.ping = ns.ping;
                            }
                        });
                        const activeTrafficPage = document.getElementById('traffic');
                        if (activeTrafficPage && activeTrafficPage.classList.contains('active')) {
                            renderTrafficChart();
                        }
                        // 节流刷新节点表/矩阵/统计（SSE 每 1s 一条，2s 一次刷新不卡顿）。
                        // 节点表走增量 syncNodesTable：行不变只 diff 单元格，全表重建会
                        // 让端口输入框失焦 + 行闪烁（生硬感主因之一）
                        if (!window.__sseRenderTimer && !document.hidden) {
                            window.__sseRenderTimer = setTimeout(() => {
                                window.__sseRenderTimer = null;
                                // 后台期间攒下的推送不回放渲染，回前台由 visibilitychange 统一补刷
                                if (document.hidden) return;
                                renderQuickStats();
                                renderDashRelayStatus();
                                renderNodeMatrix();
                                syncNodesTable();
                            }, 2000);
                        }
                    }
                }
            } catch (err) { }
        };
        source.onerror = () => {
            source.close();
            if (sseSource === source) sseSource = null;
            if (!authToken) return; // 登出/401 后不再重连
            const scheduleReconnect = () => {
                if (!authToken || sseReconnectTimer) return;
                sseReconnectTimer = setTimeout(() => {
                    sseReconnectTimer = null;
                    startTrafficSSE();
                }, 5000);
            };
            // SSE 断流可能是网络抖动（重连）或 token 失效（容器重启后内存 token 清空）。
            // EventSource onerror 拿不到状态码，用 /api/auth/check 探测：401 时 api() 会
            // 清 token + 回登录页（authToken 变空），这里 return 停止死循环重连；
            // 探测失败（网络错误）或 200 → 5s 后重连（网络抖动自愈）。
            api('/api/auth/check').then(() => {
                scheduleReconnect();
            }).catch(() => {
                scheduleReconnect();
            });
        };
    } catch (err) { }
}

// Subscriptions Management
async function loadSubs() {
    try {
        const r = await api('/api/subs');
        subState = await r.json();
        renderSubsList();
    } catch (e) { }
}

function renderSubsList() {
    const listEl = document.getElementById('sub-list');
    const sourceSelect = document.getElementById('sub-source');

    if (sourceSelect) {
        sourceSelect.innerHTML = `<option value="">Do not associate</option>`;
        subState.forEach(s => {
            const opt = document.createElement('option');
            opt.value = s.id;
            opt.textContent = `${s.name} (${s.group})`;
            sourceSelect.appendChild(opt);
        });
    }

    if (!listEl) return;
    if (subState.length === 0) {
        listEl.innerHTML = `<div style="color: var(--rock); padding: 12px 0;">No subscriptions added yet.</div>`;
        return;
    }

    listEl.innerHTML = subState.map(s => `
        <div style="display:flex; justify-content:space-between; align-items:center; border-bottom: 1px dashed var(--dim); padding: 8px 0;">
            <div>
                <strong>${escapeHtml(s.name)}</strong> <span class="group-tag">${escapeHtml(s.group)}</span>
                <div style="font-size: 10px; opacity:0.6;">${escapeHtml(s.url)}</div>
            </div>
            <div style="display:flex; gap:6px;">
                <button class="btn-action" onclick="openEditSubModal(${inlineJsArg(s.id)})">${L('EDIT')}</button>
                <button class="btn-action" onclick="refreshSub(${inlineJsArg(s.id)})">${L('SYNC')}</button>
                <button class="btn-action danger" onclick="deleteSub(${inlineJsArg(s.id)})">${L('DROP')}</button>
            </div>
        </div>
    `).join('');

    // 订阅管理页表格（subs-tbody）同步填充
    const tbody = document.getElementById('subs-tbody');
    if (tbody) {
        tbody.innerHTML = subState.map(s => {
            // 状态徽标三态：失效（stale 无快照）/ 降级（有快照兜底）/ 可用
            let badge = '';
            if (s.stale) badge = `<span class="sub-badge sub-badge-fail" title="${escapeHtml(s.lastError || '刷新失败')}">失效</span>`;
            else if (s.degraded) badge = `<span class="sub-badge sub-badge-degraded" title="${escapeHtml(s.lastError || '刷新失败，使用上次快照')}">降级</span>`;
            else badge = `<span class="sub-badge sub-badge-ok">可用 · ${escapeHtml(s.nodeCount ?? s.node_count ?? 0)} 节点</span>`;
            const enabled = s.enabled !== false;
            return `
            <tr>
                <td style="text-align: center;">
                    <input type="checkbox" class="sub-toggle" ${enabled ? 'checked' : ''}
                        onchange="toggleSubEnabled(${inlineJsArg(s.id)}, this)"
                        title="${enabled ? '已启用：参与定时刷新' : '已停用：不参与定时刷新'}">
                </td>
                <td><strong>${escapeHtml(s.name)}</strong></td>
                <td style="font-family: var(--font-mono); font-size: 11px; max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${escapeHtml(s.lastError || '')}">${escapeHtml(s.url)}</td>
                <td><span class="group-tag">${escapeHtml(s.group) || '默认分组'}</span></td>
                <td>${escapeHtml(s.nodeCount ?? s.node_count ?? '-')}</td>
                <td style="font-size: 11px; opacity: 0.8;">${escapeHtml(s.lastRefresh ? new Date(s.lastRefresh).toLocaleString() : '-')}</td>
                <td>${badge}</td>
                <td>
                    <div style="display:flex; gap:6px;">
                        <button class="btn-action" onclick="openEditSubModal(${inlineJsArg(s.id)})">${L('EDIT')}</button>
                        <button class="btn-action" onclick="refreshSub(${inlineJsArg(s.id)})">${L('SYNC')}</button>
                        <button class="btn-action danger" onclick="deleteSub(${inlineJsArg(s.id)})">${L('DROP')}</button>
                    </div>
                </td>
            </tr>`;
        }).join('');
    }
}

/** 订阅管理页内联表单添加订阅（空名称回退用链接本身） */
async function addSubscriptionFromSubsPage() {
    const url = document.getElementById('subs-url').value.trim();
    const name = document.getElementById('subs-name').value.trim();
    const group = document.getElementById('subs-group').value.trim() || '订阅节点';
    if (!url) { showToast('请输入订阅链接', 'warn'); return; }
    try {
        await api('/api/subs', {
            method: 'POST',
            body: JSON.stringify({ url, name: name || url, group })
        });
        addLog('SUCCESS', `成功添加订阅 [${name || url}]`);
        document.getElementById('subs-url').value = '';
        document.getElementById('subs-name').value = '';
        await loadSubs();
    } catch (e) {
        showToast('添加订阅错误: ' + e.message, 'error');
    }
}

/** 订阅启用/停用开关：POST /api/subs/{id}/toggle（后端 SubToggleRequest{enabled}） */
async function toggleSubEnabled(id, el) {
    const enabled = !!(el && el.checked);
    if (el) el.disabled = true;
    try {
        const r = await api(`/api/subs/${id}/toggle`, {
            method: 'POST',
            body: JSON.stringify({ enabled: enabled })
        });
        const updated = await r.json().catch(() => null);
        if (updated && typeof updated === 'object') {
            const idx = subState.findIndex(s => s.id === id);
            if (idx >= 0) subState[idx] = Object.assign({}, subState[idx], updated);
        }
        addLog('SUCCESS', `订阅已${enabled ? '启用' : '停用'}`);
        await loadSubs();
    } catch (e) {
        if (el) el.checked = !enabled;   // 失败回滚开关状态，避免界面与后端不一致
        showToast('切换订阅状态失败: ' + e.message, 'error');
    } finally {
        if (el) el.disabled = false;
    }
}

/** 每 3 小时自动刷新开关 → settings.autoRefresh（后端 scheduler 读该字段调度） */
async function saveSubAutoRefresh() {
    const chk = document.getElementById('sub-auto-refresh');
    const autoRefresh = !!(chk && chk.checked);
    try {
        const r = await api('/api/settings');
        const s = await r.json();
        await api('/api/settings', { method: 'PUT', body: JSON.stringify({ ...s, autoRefresh }) });
        addLog('INFO', `订阅自动刷新已${autoRefresh ? '开启' : '关闭'}`);
    } catch (e) {
        addLog('ERROR', '保存自动刷新设置失败: ' + e.message);
    }
}

async function addSubscription() {
    const url = document.getElementById('sub-url').value.trim();
    const name = document.getElementById('sub-name').value.trim();
    const group = document.getElementById('sub-group').value.trim() || '订阅节点';

    if (!url) { showToast('请输入订阅 URL', 'warn'); return; }

    try {
        await api('/api/subs', {
            method: 'POST',
            body: JSON.stringify({ url, name: name || url, group })
        });
        addLog('SUCCESS', `成功添加订阅 [${name || url}]`);
        document.getElementById('sub-url').value = '';
        document.getElementById('sub-name').value = '';
        await loadSubs();
    } catch (e) {
        showToast('添加订阅错误: ' + e.message, 'error');
    }
}

async function refreshSub(id) {
    addLog('INFO', `正在刷新订阅 [ID: ${id}]...`);
    try {
        const r = await api('/api/subs/refresh', {
            method: 'POST',
            body: JSON.stringify({ ids: [id], all: false })
        });
        const data = await r.json();
        const results = Array.isArray(data.results) ? data.results : [];
        const failed = results.filter(result => !result.ok);
        if (failed.length || !results.length) {
            const message = failed.map(result => result.error || '订阅刷新失败').join('；') || '未返回刷新结果';
            addLog('WARN', message);
            showToast(message, 'warn');
        } else addLog('SUCCESS', '订阅刷新成功');
        await loadSubs();
        await loadNodes();
    } catch (e) {
        addLog('ERROR', '刷新订阅失败: ' + e.message);
    }
}

async function deleteSub(id) {
    if (!await auraConfirm('确定删除该订阅？')) return;
    try {
        await api(`/api/subs/${id}`, { method: 'DELETE' });
        addLog('SUCCESS', '删除订阅成功');
        await loadSubs();
    } catch (e) {
        addLog('ERROR', '删除订阅失败: ' + e.message);
    }
}


function openEditSubModal(id) {
    const sub = subState.find(s => s.id === id);
    if (!sub) return;
    editingSubId = id;
    const setName = document.getElementById('edit-sub-name');
    const setUrl = document.getElementById('edit-sub-url');
    const setGroup = document.getElementById('edit-sub-group');
    if (setName) setName.value = sub.name || '';
    if (setUrl) setUrl.value = sub.url || '';
    if (setGroup) setGroup.value = sub.group || '';
    openModal('edit-sub-modal');
}

async function handleSaveSubEdit() {
    if (!editingSubId) { closeModal('edit-sub-modal'); return; }
    const name = document.getElementById('edit-sub-name').value.trim();
    const url = document.getElementById('edit-sub-url').value.trim();
    const group = document.getElementById('edit-sub-group').value.trim();
    const errEl = document.getElementById('edit-sub-error');
    try {
        await api(`/api/subs/${editingSubId}`, {
            method: 'PATCH',
            body: JSON.stringify({ name, url, group })
        });
        closeModal('edit-sub-modal', true);   // 提交成功后代码主动关闭
        editingSubId = null;
        addLog('SUCCESS', `订阅 [${name}] 已保存`);
        await loadSubs();
    } catch (e) {
        if (errEl) errEl.textContent = e.message;
    }
}

// System Settings & Config
function markSettingsDirty(e) {
    const id = e.target.id || '';
    if (id.startsWith('setting-')) {
        settingsDirty = true;
        settingsRevision++;
    }
}
document.addEventListener('input', markSettingsDirty);
document.addEventListener('change', markSettingsDirty);

async function loadSettings() {
    const savedRevision = settingsSaveRevision;
    try {
        const r = await api('/api/settings');
        const s = await r.json();
        if (savedRevision !== settingsSaveRevision) return;
        savedExportDomain = s.exportDomain || '';
        // 周期加载不得销毁编辑中的卡片（包括尚未触发有效字段更新的输入）。
        const relayList = document.getElementById('relay-domain-list');
        const relayFocused = relayList && relayList.contains(document.activeElement);
        if (relayDirty.size === 0 && !relayFocused) {
            relayState = Array.isArray(s.relayDomains) ? s.relayDomains : [];
            Object.keys(relayEditState).forEach(id => delete relayEditState[id]);
            renderRelayDomains();
        }
        window.__relayExits = (s.relayExits && typeof s.relayExits === 'object') ? s.relayExits : {};
        renderDashRelayStatus();
        const autoRefreshChk = document.getElementById('sub-auto-refresh');
        if (autoRefreshChk && document.activeElement !== autoRefreshChk) autoRefreshChk.checked = s.autoRefresh !== false;
        if (settingsDirty || (document.activeElement && document.activeElement.id.startsWith('setting-'))) return;

        const setVal = (id, val) => {
            const el = document.getElementById(id);
            if (el && val !== undefined) el.value = val;
        };
        const setChk = (id, val) => {
            const el = document.getElementById(id);
            if (el) el.checked = !!val;
        };

        setVal('setting-inbound-port', s.inboundPort ?? 2080);
        setVal('setting-clash-port', s.clashPort || 9095);
        setVal('setting-probe-interval', Math.max(10, s.probeInterval || 30));
        setVal('setting-log-level', s.logLevel || 'info');
        setVal('setting-listen-ip', s.listenIp || '0.0.0.0');
        setVal('setting-export-domain', savedExportDomain);
        setVal('setting-test-url', s.testUrl || 'https://www.gstatic.com/generate_204');
        setVal('setting-reserved-ports', Array.isArray(s.reservedPorts) ? s.reservedPorts.join(', ') : (s.reservedPorts || ''));

        setChk('setting-sticky-enabled', s.stickyEnabled);
        setVal('setting-sticky-timeout', s.stickyTimeout || '5m');
        setChk('setting-random-rotate-enabled', s.randomRotateEnabled);
        setVal('setting-random-rotate-interval', s.randomRotateInterval || 30);
    } catch (e) { }
}

async function saveSystemSettings() {
    const revision = settingsRevision;
    const getVal = (id) => { const el = document.getElementById(id); return el ? el.value : ''; };
    const getChk = (id) => { const el = document.getElementById(id); return el ? el.checked : false; };

    const reservedStr = getVal('setting-reserved-ports');
    const reservedPorts = reservedStr.split(/[\n,]+/).map(p => parseInt(p.trim())).filter(p => !isNaN(p));

    const parsedInboundPort = parseInt(getVal('setting-inbound-port'), 10);
    const payload = {
        inboundPort: Number.isNaN(parsedInboundPort) ? 2080 : parsedInboundPort,
        clashPort: parseInt(getVal('setting-clash-port')) || 9095,
        probeInterval: Math.max(10, parseInt(getVal('setting-probe-interval')) || 30),
        logLevel: getVal('setting-log-level') || 'info',
        listenIp: getVal('setting-listen-ip') || '0.0.0.0',
        exportDomain: getVal('setting-export-domain').trim(),
        testUrl: getVal('setting-test-url') || 'https://www.gstatic.com/generate_204',
        reservedPorts: reservedPorts,
        stickyEnabled: getChk('setting-sticky-enabled'),
        stickyTimeout: getVal('setting-sticky-timeout') || '5m',
        randomRotateEnabled: getChk('setting-random-rotate-enabled'),
        randomRotateInterval: parseInt(getVal('setting-random-rotate-interval')) || 30,
        autoRefresh: getChk('sub-auto-refresh'),   // 全量 PUT 不能冲掉订阅自动刷新开关
        // 全量 PUT 不能冲掉轮询域名（否则 settings 覆盖后 relay 卡片消失、后续 upsert 清表）
        relayDomains: Array.isArray(relayState) ? relayState : []
    };

    try {
        // 保存前重新拉取服务端最新 settings 再合并：避免两次保存并发时，后提交者用页面打开时的旧快照覆盖对方字段
        let current = {};
        try {
            const cur = await api('/api/settings');
            current = (await cur.json().catch(() => ({}))) || {};
        } catch (e) { current = {}; }
        const merged = Object.assign({}, current, payload);
        // relayDomains 以服务端为准：表单不编辑它（域名增删改走独立入口），用旧快照覆盖会丢改动
        if (Array.isArray(current.relayDomains)) merged.relayDomains = current.relayDomains;
        const r = await api('/api/settings', {
            method: 'PUT',
            body: JSON.stringify(merged)
        });
        const data = await r.json().catch(() => ({}));
        settingsSaveRevision++;
        savedExportDomain = data.exportDomain ?? payload.exportDomain;
        if (revision === settingsRevision) {
            settingsDirty = false;
            const field = document.getElementById('setting-export-domain');
            if (field) field.value = savedExportDomain;
        }
        if (data.configApplied === false) {
            addLog('WARN', `系统设置已保存，但配置未生效：${data.configMessage || ''}`);
            showToast(`设置已保存，但配置未生效：${data.configMessage || '请查看系统日志'}`, 'warn', 5000);
        } else {
            addLog('SUCCESS', data.configReloaded === false
                ? '系统设置保存成功，无需重载内核' : '系统设置保存成功，配置热重载已生效');
            showToast('系统设置已应用');
        }
    } catch (e) {
        addLog('ERROR', '保存系统设置失败: ' + e.message);
        showToast('保存系统设置失败: ' + e.message, 'error');
    }
}

async function loadConfig() {
    try {
        const r = await api('/api/config');
        const data = await r.json();
        const codeEl = document.getElementById('config-json-code');
        if (codeEl && data.config) {
            codeEl.textContent = JSON.stringify(data.config, null, 2);
        }
    } catch (e) { }
}

/** 复制配置 JSON 到剪贴板 */
function copyConfigJson() {
    const codeEl = document.getElementById('config-json-code');
    if (!codeEl || !codeEl.textContent) return;
    return copyToClipboard(codeEl.textContent);
}

/** 下载 config.json */
function downloadConfigFile() {
    const codeEl = document.getElementById('config-json-code');
    if (!codeEl || !codeEl.textContent) return;
    const blob = new Blob([codeEl.textContent], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'config.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    addLog('SUCCESS', 'config.json 已下载');
}

function fallbackCopy(text) {
    const previousFocus = document.activeElement;
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.cssText = 'position:fixed;left:-9999px;top:0;';
    document.body.appendChild(ta);
    ta.select();
    try { return document.execCommand('copy') === true; }
    finally {
        ta.remove();
        if (previousFocus && previousFocus.isConnected) previousFocus.focus();
    }
}

async function addRelayDomain() {
    try {
        // 读取当前 settings，直接追加一张默认卡片（字段在卡片内联编辑，无弹窗）
        const r = await api('/api/settings');
        const s = await r.json();
        const list = Array.isArray(s.relayDomains) ? s.relayDomains : [];
        const maxPort = list.length > 0 ? Math.max(...list.map(x => parseInt(x.port) || 0), 33440) : 33439;
        list.push({
            id: 'relay-' + Date.now().toString(36),
            domain: 'relay' + (list.length + 1) + '.example.com',
            port: maxPort + 1,
            authUser: 'relayuser',
            authPass: 'relaypass',
            groups: ['ALL']
        });
        await api('/api/settings', { method: 'PUT', body: JSON.stringify({ ...s, relayDomains: list }) });
        relayState = list;
        renderDashRelayStatus();
        addLog('SUCCESS', `已添加轮询域名，请在卡片上填写域名/端口/用户/密码`);
        renderRelayDomains();
    } catch (e) {
        showToast('添加轮询域名失败: ' + e.message, 'error');
    }
}

/** relay 卡片本地编辑缓冲：字段改动只记内存（不落库），点"保存并生效"才全量 PUT */
const relayEditState = Object.create(null);   // rd.id -> {domain, port, authUser, authPass, groups}
const relayDirty = new Set(); // 有未保存修改的 rd.id

/** 生成「切IP触发」链接：账密做 URL 编码（含 @ : / # % 时链接才不会被拆错）；
 *  账密为空时后端实际使用默认账密 relayuser / relaypass，这里保持一致。 */
function relayRotateUri(ed) {
    const user = ed.authUser || 'relayuser';
    const pass = (ed.authPass || 'relaypass') + '-1';
    return `socks5://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${ed.domain}:${ed.port}`;
}

/** 渲染轮询域名卡片（本地编辑 + 保存按钮；保存时才 PUT /api/settings 并显示配置生效结果） */
function renderRelayDomains() {
    const listEl = document.getElementById('relay-domain-list');
    if (!listEl) return;
    if (!relayState || relayState.length === 0) {
        listEl.innerHTML = `<div style="color: var(--rock); padding: 12px 0;">暂无轮询域名，点击上方添加。</div>`;
        return;
    }
    const groups = Array.from(new Set(nodeState.map(n => n.group || '默认分组')));
    const allGroups = ['ALL', ...groups];

    listEl.innerHTML = relayState.map((rd, idx) => {
        const ed = relayEditState[rd.id] || { domain: rd.domain, port: rd.port, authUser: rd.authUser, authPass: rd.authPass, groups: [...(rd.groups || [])] };
        const dirty = relayDirty.has(rd.id);
        const uri = `socks5://${ed.authUser || ''}:${ed.authPass || ''}@${ed.domain}:${ed.port}`;
        const rotateUri = relayRotateUri(ed);
        return `<div id="relay-card-${escapeHtml(rd.id)}" style="border:1px solid rgba(180,165,140,.18); border-radius:8px; padding:14px 16px; background:rgba(11,15,20,.5);">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
                <span class="relay-card-title" style="font-weight:600; font-size:15px;">域名 ${idx + 1}${dirty ? '<span class="relay-dirty-tag" style="color:#e0b84f; font-size:11px;"> (未保存)</span>' : ''}</span>
                <div style="display:flex; gap:8px;">
                    <button class="btn-action relay-save-btn ${dirty ? 'primary' : ''}" ${dirty ? '' : 'disabled style="opacity:.45; cursor:not-allowed;"'} onclick="saveRelayDomain(${inlineJsArg(rd.id)})">${dirty ? '保存并生效' : '已保存 ✓'}</button>
                    <button class="btn-action danger" onclick="removeRelayDomain(${inlineJsArg(rd.id)})">删除</button>
                </div>
            </div>
            <div style="display:grid; grid-template-columns: 1.5fr 0.7fr 0.7fr 0.7fr; gap:12px; margin-bottom:10px;">
                <div><label class="form-label" style="font-size:12px;">域名 / IP</label>
                    <input type="text" class="form-input" value="${escapeHtml(ed.domain || '')}" oninput="relayEditField(${inlineJsArg(rd.id)},'domain',this.value)"></div>
                <div><label class="form-label" style="font-size:12px;">端口</label>
                    <input type="number" class="form-input" value="${escapeHtml(ed.port)}" oninput="relayEditField(${inlineJsArg(rd.id)},'port',this.value)"></div>
                <div><label class="form-label" style="font-size:12px;">用户</label>
                    <input type="text" class="form-input" value="${escapeHtml(ed.authUser || '')}" oninput="relayEditField(${inlineJsArg(rd.id)},'authUser',this.value)"></div>
                <div><label class="form-label" style="font-size:12px;">密码</label>
                    <input type="text" class="form-input" value="${escapeHtml(ed.authPass || '')}" oninput="relayEditField(${inlineJsArg(rd.id)},'authPass',this.value)"></div>
            </div>
            <div style="display:flex; flex-wrap:wrap; gap:10px; align-items:center;">
                <span style="font-size:12px; opacity:0.8;">轮询分组：</span>
                ${allGroups.map(g => `
                    <label style="font-size:12px; cursor:pointer; display:flex; align-items:center; gap:4px;">
                        <input type="checkbox" ${(ed.groups || []).includes(g) ? 'checked' : ''} onchange="relayEditGroup(${inlineJsArg(rd.id)},${inlineJsArg(g)},this.checked)"> ${escapeHtml(g)}
                    </label>`).join('')}
            </div>
            <div style="margin-top:10px; display:flex; align-items:center; gap:8px; font-family: var(--font-mono); font-size:11px; opacity:0.85;">
                <span style="opacity:0.65; flex-shrink:0;">常规入口：</span>
                <span class="relay-uri-text" style="word-break:break-all;">${escapeHtml(uri)}</span>
                <button class="btn-action" onclick="copyToClipboard(this.previousElementSibling.textContent)">复制</button>
            </div>
            <div style="margin-top:6px; display:flex; align-items:center; gap:8px; font-family: var(--font-mono); font-size:11px; opacity:0.85;">
                <span style="color:var(--gold, #c8b89a); opacity:0.85; flex-shrink:0;">切IP触发：</span>
                <span class="relay-rotate-uri-text" style="word-break:break-all; color:var(--gold, #c8b89a);">${escapeHtml(rotateUri)}</span>
                <button class="btn-action" onclick="copyToClipboard(this.previousElementSibling.textContent)">复制切IP</button>
            </div>
            <div style="margin-top:4px; font-size:11px; opacity:0.5;">请求一次切IP链接即自动切换至下一存活节点（兼容密码后缀 -1 / -next / %2F1，切换后常规入口保持新IP）</div>
        </div>`;
    }).join('');
}

/** 本地编辑 relay 字段（不落库，只标记脏 + 局部刷新按钮状态/URI 预览，避免整卡重渲染失焦） */
function relayEditField(id, field, val) {
    const rd = relayState.find(x => x.id === id);
    if (!rd) return;
    const ed = relayEditState[id] || (relayEditState[id] = { domain: rd.domain, port: rd.port, authUser: rd.authUser, authPass: rd.authPass, groups: [...(rd.groups || [])] });
    if (field === 'port') {
        ed.port = val;
    } else {
        ed[field] = val;
    }
    relayDirty.add(id);
    const card = document.getElementById('relay-card-' + id);
    if (card) {
        const btn = card.querySelector('.relay-save-btn');
        if (btn) {
            btn.textContent = '保存并生效';
            btn.classList.add('primary');
            btn.removeAttribute('disabled');
            btn.style.opacity = '';
            btn.style.cursor = '';
        }
        const title = card.querySelector('.relay-card-title');
        if (title && !title.querySelector('.relay-dirty-tag')) {
            const tag = document.createElement('span');
            tag.className = 'relay-dirty-tag';
            tag.style.cssText = 'color:#e0b84f; font-size:11px;';
            tag.textContent = ' (未保存)';
            title.appendChild(tag);
        }
        const uriEl = card.querySelector('.relay-uri-text');
        if (uriEl) uriEl.textContent = `socks5://${ed.authUser || ''}:${ed.authPass || ''}@${ed.domain}:${ed.port}`;
        const rotUriEl = card.querySelector('.relay-rotate-uri-text');
        if (rotUriEl) rotUriEl.textContent = relayRotateUri(ed);
    }
}

/** 本地勾选轮询分组（不落库，保存时一并提交） */
function relayEditGroup(id, group, checked) {
    const rd = relayState.find(x => x.id === id);
    if (!rd) return;
    const ed = relayEditState[id] || (relayEditState[id] = { domain: rd.domain, port: rd.port, authUser: rd.authUser, authPass: rd.authPass, groups: [...(rd.groups || [])] });
    if (!Array.isArray(ed.groups)) ed.groups = [];
    if (checked && !ed.groups.includes(group)) ed.groups.push(group);
    if (!checked) ed.groups = ed.groups.filter(g => g !== group);
    relayDirty.add(id);
    const card = document.getElementById('relay-card-' + id);
    if (card) {
        const btn = card.querySelector('.relay-save-btn');
        if (btn) {
            btn.textContent = '保存并生效';
            btn.classList.add('primary');
            btn.removeAttribute('disabled');
            btn.style.opacity = '';
            btn.style.cursor = '';
        }
    }
}

/** 保存单张 relay 卡片（本地编辑 → 全量 PUT → 显示配置是否真正生效） */
async function saveRelayDomain(id) {
    const rd = relayState.find(x => x.id === id);
    if (!rd) return;
    const ed = relayEditState[id] || { domain: rd.domain, port: rd.port, authUser: rd.authUser, authPass: rd.authPass, groups: [...(rd.groups || [])] };
    const domain = (ed.domain || '').trim();
    const port = parseInt(ed.port, 10);
    if (!domain) { showToast('域名 / IP 不能为空', 'warn'); return; }
    if (!port || port < 1024 || port > 65535) { showToast('端口无效（1024-65535）', 'warn'); return; }
    if (!ed.authUser) { showToast('用户名不能为空（客户端连接需要认证）', 'warn'); return; }
    // 端口冲突预检：inbounds listen_port 唯一，同端口不同域名必冲突
    const clash = relayState.find(x => x.id !== id && parseInt(x.port, 10) === port);
    if (clash) { showToast(`端口 ${port} 已被 [${clash.domain}] 占用，请先修改端口`, 'warn', 5000); return; }
    try {
        const r = await api('/api/settings');
        const s = await r.json();
        const list = Array.isArray(s.relayDomains) ? s.relayDomains : [];
        const rd2 = list.find(x => x.id === id);
        if (!rd2) { showToast('该轮询域名已被删除，请刷新页面', 'warn'); return; }
        rd2.domain = domain;
        rd2.port = port;
        rd2.authUser = ed.authUser;
        rd2.authPass = ed.authPass || '';
        rd2.groups = (Array.isArray(ed.groups) && ed.groups.length) ? ed.groups : ['ALL'];
        const save = await api('/api/settings', { method: 'PUT', body: JSON.stringify({ ...s, relayDomains: list }) });
        const data = await save.json().catch(() => ({}));
        relayState = list;
        delete relayEditState[id];
        relayDirty.delete(id);
        renderDashRelayStatus();
        renderRelayDomains();
        if (data && data.configApplied) {
            addLog('SUCCESS', `轮询域名已保存，配置已生效：${data.configMessage || ''}`);
            showToast(`已保存，配置已生效${data.configMessage ? '：' + data.configMessage : ''}`);
        } else {
            addLog('WARN', `轮询域名已保存，但配置未生效：${(data && data.configMessage) || '请查看系统日志'}`);
            showToast(`已保存，但配置未生效：${(data && data.configMessage) || '请查看系统日志'}`, 'warn', 5000);
        }
    } catch (e) {
        showToast('保存失败: ' + e.message, 'error');
    }
}

/** 复制文本到剪贴板（通用） */
async function copyToClipboard(text) {
    try {
        let copied = false;
        if (navigator.clipboard && navigator.clipboard.writeText) {
            try { await navigator.clipboard.writeText(text); copied = true; }
            catch (e) { /* HTTP / 权限拒绝时尝试旧版复制通道 */ }
        }
        if (!copied) copied = fallbackCopy(text);
        if (!copied) throw new Error('浏览器拒绝复制，请手动选择文本');
        addLog('SUCCESS', '已复制到剪贴板');
        return true;
    } catch (e) {
        addLog('ERROR', '复制失败: ' + e.message);
        showToast('复制失败，请手动选择文本', 'warn');
        return false;
    }
}

async function removeRelayDomain(id) {
    if (!await auraConfirm('确定删除该轮询域名？')) return;
    try {
        const r = await api('/api/settings');
        const s = await r.json();
        const list = (Array.isArray(s.relayDomains) ? s.relayDomains : []).filter(rd => rd.id !== id);
        await api('/api/settings', { method: 'PUT', body: JSON.stringify({ ...s, relayDomains: list }) });
        addLog('SUCCESS', `已删除轮询域名 ${id}`);
        relayState = list;
        delete relayEditState[id];
        relayDirty.delete(id);
        renderDashRelayStatus();
        renderRelayDomains();
    } catch (e) {
        showToast('删除失败: ' + e.message, 'error');
    }
}

function clearSystemLogs() {
    bgLogs = [];
    const terminalEl = document.getElementById('system-logs-container');
    if (terminalEl) terminalEl.innerHTML = `<div style="color: var(--rock); font-size: 11px;">[INFO] 系统运行与端口调度日志加载完成。</div>`;
    addLog('INFO', '日志控制台已清空');
}

function loadDemoNodes() {
    showToast('正在重新载入节点列表...');
    loadNodes();
}

function clearAllData() {
    return resetAllTraffic();
}

// Initial Page Lifecycle Hook
window.addEventListener('load', async () => {
    saveOriginalTexts(document.body);
    setLanguage(currentLang);

    // Initial check for authorization status
    await checkAuth();

    document.querySelectorAll('#login-screen .scramble-text').forEach(el => {
        new TextScramble(el).setText(el.getAttribute('data-text') || el.innerText);
    });
});
