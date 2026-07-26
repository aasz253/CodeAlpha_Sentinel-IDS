/**
 * Sentinel IDS - Main JavaScript
 *
 * Shared utilities, Socket.IO connection, theme toggle, and
 * timezone-aware time formatting.
 */

// ---------------------------------------------------------------------------
// Socket.IO real-time connection
// ---------------------------------------------------------------------------

const socket = io();

socket.on('connect', function() {
    const el = document.getElementById('connection-status');
    if (el) {
        el.innerHTML = '<span class="status-dot bg-success"></span><span>Connected</span>';
    }
});

socket.on('disconnect', function() {
    const el = document.getElementById('connection-status');
    if (el) {
        el.innerHTML = '<span class="status-dot bg-danger"></span><span>Disconnected</span>';
    }
});

socket.on('new_alert', function(data) {
    const badge = document.getElementById('alert-badge');
    if (badge) {
        const current = parseInt(badge.textContent) || 0;
        badge.textContent = current + 1;
        badge.classList.add('animate__animated', 'animate__pulse');
        setTimeout(() => badge.classList.remove('animate__animated', 'animate__pulse'), 600);
    }
});

// ---------------------------------------------------------------------------
// Timezone-aware formatting
//
// The server sends ISO-8601 timestamps with a "Z" suffix (UTC).
// new Date("2026-07-26T08:04:12.000Z") correctly parses as UTC,
// then toLocaleTimeString() automatically converts to the browser's
// local timezone.
// ---------------------------------------------------------------------------

const USER_TIMEZONE = Intl.DateTimeFormat().resolvedOptions().timeZone;

/**
 * Format a UTC ISO timestamp to a short local-time string.
 * Example output: "Jul 26, 10:04:12 AM"
 */
function formatTime(ts) {
    if (!ts) return '-';
    const d = new Date(ts);
    return d.toLocaleString('en-US', {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        timeZoneName: 'short',
    });
}

/**
 * Format a UTC ISO timestamp to time-only local string.
 * Example output: "10:04:12 AM"
 */
function formatTimeShort(ts) {
    if (!ts) return '-';
    return new Date(ts).toLocaleTimeString('en-US', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
    });
}

/**
 * Format a UTC ISO timestamp to a full local datetime string.
 * Example output: "Jul 26, 2026 10:04:12 AM IST"
 */
function formatTimeFull(ts) {
    if (!ts) return '-';
    return new Date(ts).toLocaleString('en-US', {
        weekday: 'short',
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        timeZoneName: 'short',
    });
}

/**
 * Format a UTC ISO timestamp to a date-only local string.
 * Example output: "Sat, Jul 26, 2026"
 */
function formatDate(ts) {
    if (!ts) return '-';
    return new Date(ts).toLocaleDateString('en-US', {
        weekday: 'short',
        month: 'short',
        day: 'numeric',
        year: 'numeric',
    });
}

// Display detected timezone in the navbar
document.addEventListener('DOMContentLoaded', function() {
    const tzEl = document.getElementById('timezone-display');
    if (tzEl) {
        tzEl.textContent = USER_TIMEZONE;
    }
});

// ---------------------------------------------------------------------------
// Sidebar toggle
// ---------------------------------------------------------------------------

function toggleSidebar() {
    document.getElementById('sidebar').classList.toggle('active');
}

// ---------------------------------------------------------------------------
// Dark / Light theme toggle
// ---------------------------------------------------------------------------

function toggleTheme() {
    const html = document.documentElement;
    const current = html.getAttribute('data-bs-theme');
    const next = current === 'dark' ? 'light' : 'dark';
    html.setAttribute('data-bs-theme', next);
    localStorage.setItem('theme', next);
    const icon = document.getElementById('theme-icon');
    if (icon) {
        icon.className = next === 'dark' ? 'bi bi-moon-stars-fill' : 'bi bi-sun-fill';
    }
}

(function() {
    const saved = localStorage.getItem('theme') || 'dark';
    document.documentElement.setAttribute('data-bs-theme', saved);
    const icon = document.getElementById('theme-icon');
    if (icon) {
        icon.className = saved === 'dark' ? 'bi bi-moon-stars-fill' : 'bi bi-sun-fill';
    }
})();

// ---------------------------------------------------------------------------
// Category filter population
// ---------------------------------------------------------------------------

document.addEventListener('DOMContentLoaded', function() {
    loadCategories();
});

function loadCategories() {
    fetch('/api/categories').then(r => r.json()).then(data => {
        const selects = document.querySelectorAll('#filter-category, #log-category');
        selects.forEach(select => {
            const current = select.value;
            select.innerHTML = '<option value="">All Categories</option>';
            data.categories.forEach(c => {
                select.innerHTML += `<option value="${c.name}" ${c.name === current ? 'selected' : ''}>${c.name} (${c.count})</option>`;
            });
        });
    });
}

// ---------------------------------------------------------------------------
// HTML escaping
// ---------------------------------------------------------------------------

function escapeHtml(s) {
    const d = document.createElement('div');
    d.textContent = s;
    return d.innerHTML;
}
