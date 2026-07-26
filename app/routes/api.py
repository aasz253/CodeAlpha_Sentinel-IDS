"""
Sentinel IDS - Alert REST API
================================

JSON endpoints consumed by the dashboard frontend.  All routes
require an authenticated session.

Endpoints
---------
GET  /api/stats               Aggregated dashboard statistics
GET  /api/alerts              Paginated alert list with filters
GET  /api/alerts/<id>         Single alert detail
POST /api/alerts/<id>/ack     Acknowledge one alert
POST /api/alerts/ack-all      Acknowledge all unacknowledged alerts
DELETE /api/alerts/<id>       Delete an alert
GET  /api/attackers           Top attacker IPs ranked by count
GET  /api/timeline            Recent alerts for timeline view
GET  /api/categories          Alert category breakdown
GET  /api/severity-dist       Severity distribution counts
GET  /api/daily-trend         Daily alert counts for N days
"""

from datetime import datetime, timedelta, timezone
import logging

from flask import Blueprint, request, jsonify
from flask_login import login_required
from sqlalchemy import func, desc

from app import db
from app.models import Alert

logger = logging.getLogger(__name__)
api_bp = Blueprint("api", __name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _alert_to_dict(alert: Alert) -> dict:
    """Serialize an Alert ORM object to a JSON-safe dict."""
    return {
        "id": alert.id,
        "timestamp": alert.timestamp.isoformat() if alert.timestamp else None,
        "sid": alert.sid,
        "severity": alert.severity,
        "severity_label": alert.severity_label,
        "source_ip": alert.source_ip,
        "dest_ip": alert.dest_ip,
        "source_port": alert.source_port,
        "dest_port": alert.dest_port,
        "protocol": alert.protocol,
        "category": alert.category,
        "message": alert.message,
        "raw_log": alert.raw_log,
        "action": alert.action,
        "acknowledged": alert.acknowledged,
        "blocked": getattr(alert, "blocked", False),
        "mitre_technique_id": getattr(alert, "mitre_technique_id", None),
        "mitre_technique_name": getattr(alert, "mitre_technique_name", None),
        "mitre_tactic": getattr(alert, "mitre_tactic", None),
        "source_country": getattr(alert, "source_country", None),
        "source_country_code": getattr(alert, "source_country_code", None),
        "source_city": getattr(alert, "source_city", None),
        "source_latitude": getattr(alert, "source_latitude", None),
        "source_longitude": getattr(alert, "source_longitude", None),
        "source_isp": getattr(alert, "source_isp", None),
    }


def _paginate_args() -> tuple[int, int]:
    """Extract and clamp page / per_page from request query string."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = request.args.get("per_page", 50, type=int)
    per_page = max(1, min(per_page, 200))
    return page, per_page


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------

@api_bp.route("/stats")
@login_required
def get_stats():
    """
    Aggregated statistics for the dashboard cards and charts.

    Response::

        {
            "total_alerts": int,
            "today_alerts": int,
            "severity": {"high": 3, "medium": 5, ...},
            "categories": [{"category": "Exploit", "count": 4}, ...],
            "hourly_trend": [{"hour": "14:00", "count": 2}, ...],
            "top_attacker": {"ip": "...", "count": N} | null,
            "top_category": {"name": "...", "count": N} | null
        }
    """
    total = Alert.query.count()
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    today_count = Alert.query.filter(Alert.timestamp >= today).count()

    severity_counts = (
        db.session.query(Alert.severity_label, func.count(Alert.id))
        .group_by(Alert.severity_label)
        .all()
    )

    category_counts = (
        db.session.query(Alert.category, func.count(Alert.id))
        .group_by(Alert.category)
        .order_by(desc(func.count(Alert.id)))
        .limit(10)
        .all()
    )

    hour_counts = []
    for i in range(24):
        hour = (datetime.now(timezone.utc) - timedelta(hours=23 - i)).replace(
            minute=0, second=0, microsecond=0
        )
        nxt = hour + timedelta(hours=1)
        cnt = Alert.query.filter(
            Alert.timestamp >= hour, Alert.timestamp < nxt
        ).count()
        hour_counts.append({"hour": hour.strftime("%H:00"), "count": cnt})

    top_src = (
        db.session.query(Alert.source_ip, func.count(Alert.id).label("cnt"))
        .filter(Alert.source_ip.isnot(None))
        .group_by(Alert.source_ip)
        .order_by(desc("cnt"))
        .first()
    )

    top_cat = (
        db.session.query(Alert.category, func.count(Alert.id).label("cnt"))
        .filter(Alert.category.isnot(None))
        .group_by(Alert.category)
        .order_by(desc("cnt"))
        .first()
    )

    return jsonify({
        "total_alerts": total,
        "today_alerts": today_count,
        "severity": {label: cnt for label, cnt in severity_counts},
        "categories": [{"category": c, "count": n} for c, n in category_counts],
        "hourly_trend": hour_counts,
        "top_attacker": (
            {"ip": top_src[0], "count": top_src[1]} if top_src else None
        ),
        "top_category": (
            {"name": top_cat[0], "count": top_cat[1]} if top_cat else None
        ),
    })


# ---------------------------------------------------------------------------
# Alert CRUD
# ---------------------------------------------------------------------------

@api_bp.route("/alerts")
@login_required
def get_alerts():
    """
    Paginated, filterable alert list.

    Query parameters:
        page (int): Page number (default 1).
        per_page (int): Results per page (default 50, max 200).
        severity (str): Filter by severity label.
        category (str): Filter by category name.
        source_ip (str): Filter by source IP.
        search (str): Full-text search across message, SID, IPs.
        start_date (str): ISO-8601 lower bound.
        end_date (str): ISO-8601 upper bound.
    """
    page, per_page = _paginate_args()
    query = Alert.query

    severity = request.args.get("severity")
    category = request.args.get("category")
    source_ip = request.args.get("source_ip")
    search = request.args.get("search")
    start_date = request.args.get("start_date")
    end_date = request.args.get("end_date")

    if severity:
        query = query.filter(Alert.severity_label == severity)
    if category:
        query = query.filter(Alert.category == category)
    if source_ip:
        query = query.filter(Alert.source_ip == source_ip)
    if search:
        term = f"%{search}%"
        query = query.filter(
            db.or_(
                Alert.message.ilike(term),
                Alert.sid.ilike(term),
                Alert.source_ip.ilike(term),
                Alert.dest_ip.ilike(term),
                Alert.category.ilike(term),
            )
        )
    if start_date:
        try:
            query = query.filter(
                Alert.timestamp >= datetime.fromisoformat(start_date.replace("Z", "+00:00"))
            )
        except ValueError:
            pass
    if end_date:
        try:
            query = query.filter(
                Alert.timestamp <= datetime.fromisoformat(end_date.replace("Z", "+00:00"))
            )
        except ValueError:
            pass

    pagination = (
        query.order_by(desc(Alert.timestamp))
        .paginate(page=page, per_page=per_page, error_out=False)
    )

    return jsonify({
        "alerts": [_alert_to_dict(a) for a in pagination.items],
        "total": pagination.total,
        "pages": pagination.pages,
        "current_page": pagination.page,
        "per_page": per_page,
    })


@api_bp.route("/alerts/<int:alert_id>")
@login_required
def get_alert(alert_id):
    """Return full details for a single alert."""
    alert = Alert.query.get_or_404(alert_id)
    return jsonify(_alert_to_dict(alert))


@api_bp.route("/alerts/<int:alert_id>/acknowledge", methods=["POST"])
@login_required
def acknowledge_alert(alert_id):
    """Mark a single alert as acknowledged."""
    alert = Alert.query.get_or_404(alert_id)
    alert.acknowledged = True
    db.session.commit()
    return jsonify({"status": "ok"})


@api_bp.route("/alerts/acknowledge-all", methods=["POST"])
@login_required
def acknowledge_all():
    """Mark every unacknowledged alert as acknowledged."""
    Alert.query.filter_by(acknowledged=False).update({"acknowledged": True})
    db.session.commit()
    return jsonify({"status": "ok"})


@api_bp.route("/alerts/delete/<int:alert_id>", methods=["DELETE"])
@login_required
def delete_alert(alert_id):
    """Permanently delete an alert."""
    alert = Alert.query.get_or_404(alert_id)
    db.session.delete(alert)
    db.session.commit()
    return jsonify({"status": "ok"})


# ---------------------------------------------------------------------------
# Analytics
# ---------------------------------------------------------------------------

@api_bp.route("/attackers")
@login_required
def get_top_attackers():
    """
    Top attacking IPs ranked by alert count.

    Query: ``limit`` (int, default 10).
    """
    limit = min(request.args.get("limit", 10, type=int), 50)
    rows = (
        db.session.query(
            Alert.source_ip,
            func.count(Alert.id).label("count"),
            func.max(Alert.severity).label("max_severity"),
            func.max(Alert.timestamp).label("last_seen"),
        )
        .filter(Alert.source_ip.isnot(None))
        .group_by(Alert.source_ip)
        .order_by(desc("count"))
        .limit(limit)
        .all()
    )
    return jsonify({
        "attackers": [
            {
                "ip": r.source_ip,
                "count": r.count,
                "max_severity": r.max_severity,
                "last_seen": r.last_seen.isoformat() if r.last_seen else None,
            }
            for r in rows
        ]
    })


@api_bp.route("/timeline")
@login_required
def get_timeline():
    """
    Recent alerts in reverse-chronological order.

    Query: ``limit`` (int, default 50).
    """
    limit = min(request.args.get("limit", 50, type=int), 200)
    alerts = Alert.query.order_by(desc(Alert.timestamp)).limit(limit).all()
    return jsonify({"alerts": [_alert_to_dict(a) for a in alerts]})


@api_bp.route("/categories")
@login_required
def get_categories():
    """Return all categories with their alert counts."""
    rows = (
        db.session.query(Alert.category, func.count(Alert.id))
        .group_by(Alert.category)
        .order_by(desc(func.count(Alert.id)))
        .all()
    )
    return jsonify({"categories": [{"name": c, "count": n} for c, n in rows]})


@api_bp.route("/severity-distribution")
@login_required
def get_severity_distribution():
    """Return severity label counts."""
    rows = (
        db.session.query(Alert.severity_label, func.count(Alert.id))
        .group_by(Alert.severity_label)
        .all()
    )
    return jsonify({
        "distribution": [{"severity": s, "count": n} for s, n in rows]
    })


@api_bp.route("/daily-trend")
@login_required
def get_daily_trend():
    """
    Daily alert count for the last N days.

    Query: ``days`` (int, default 7).
    """
    days = min(request.args.get("days", 7, type=int), 90)
    trend = []
    for i in range(days):
        day = (datetime.now(timezone.utc) - timedelta(days=i)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        nxt = day + timedelta(days=1)
        cnt = Alert.query.filter(
            Alert.timestamp >= day, Alert.timestamp < nxt
        ).count()
        trend.append({"date": day.strftime("%Y-%m-%d"), "count": cnt})
    trend.reverse()
    return jsonify({"trend": trend})


# ---------------------------------------------------------------------------
# GeoIP
# ---------------------------------------------------------------------------

@api_bp.route("/geo/<ip>")
@login_required
def get_geo(ip):
    """Lookup geographic info for a single IP."""
    from app.modules.geoip import lookup_ip
    return jsonify(lookup_ip(ip))


@api_bp.route("/geo-map")
@login_required
def get_geo_map():
    """
    Return all unique attacker IPs with their geo coordinates.
    Used to render the world map visualization.
    """
    rows = (
        db.session.query(
            Alert.source_ip,
            func.count(Alert.id).label("count"),
            func.max(Alert.severity).label("max_severity"),
            Alert.source_country,
            Alert.source_country_code,
            Alert.source_city,
            Alert.source_latitude,
            Alert.source_longitude,
            Alert.source_isp,
        )
        .filter(
            Alert.source_ip.isnot(None),
            Alert.source_latitude.isnot(None),
            Alert.source_latitude != 0.0,
        )
        .group_by(Alert.source_ip)
        .order_by(desc("count"))
        .limit(100)
        .all()
    )

    markers = []
    for r in rows:
        markers.append({
            "ip": r.source_ip,
            "count": r.count,
            "max_severity": r.max_severity,
            "country": r.source_country,
            "country_code": r.source_country_code,
            "city": r.source_city,
            "lat": r.source_latitude,
            "lon": r.source_longitude,
            "isp": r.source_isp,
        })

    return jsonify({"markers": markers})


# ---------------------------------------------------------------------------
# MITRE ATT&CK
# ---------------------------------------------------------------------------

@api_bp.route("/mitre-summary")
@login_required
def get_mitre_summary():
    """Return MITRE ATT&CK technique distribution across all alerts."""
    rows = (
        db.session.query(
            Alert.mitre_technique_id,
            Alert.mitre_technique_name,
            Alert.mitre_tactic,
            func.count(Alert.id).label("count"),
        )
        .filter(Alert.mitre_technique_id.isnot(None))
        .group_by(
            Alert.mitre_technique_id,
            Alert.mitre_technique_name,
            Alert.mitre_tactic,
        )
        .order_by(desc("count"))
        .all()
    )

    return jsonify({
        "techniques": [
            {
                "technique_id": r.mitre_technique_id,
                "technique_name": r.mitre_technique_name,
                "tactic": r.mitre_tactic,
                "count": r.count,
            }
            for r in rows
        ]
    })
