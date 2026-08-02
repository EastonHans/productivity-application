"""
routes/entry_routes.py
----------------------
CRUD endpoints for journal entries.

All routes require a valid JWT. Every query is filtered to the
logged-in user's entries only.

Status codes used:
    401 - missing or invalid JWT (handled by @jwt_required)
    403 - valid JWT but the entry belongs to someone else
    404 - entry not found
    400 - missing or invalid fields

GET    /entries        - list entries, paginated
POST   /entries        - create an entry
GET    /entries/<id>   - get a single entry
PATCH  /entries/<id>   - update an entry
DELETE /entries/<id>   - delete an entry
"""

from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity

from models import db, JournalEntry

entry_bp = Blueprint("entries", __name__)


def _get_current_user_id() -> int:
    return int(get_jwt_identity())


def _check_ownership(entry: JournalEntry, user_id: int):
    """Returns a 403 response if the entry doesn't belong to user_id, otherwise None."""
    if entry.user_id != user_id:
        return jsonify({"error": "You do not have permission to access this entry."}), 403
    return None


@entry_bp.route("", methods=["GET"])
@jwt_required()
def get_entries():
    """
    Get the logged-in user's entries, newest first.

    Query params:
        page     - page number, default 1
        per_page - results per page, default 10, max 50
    """
    user_id = _get_current_user_id()

    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(50, max(1, int(request.args.get("per_page", 10))))
    except ValueError:
        return jsonify({"error": "page and per_page must be integers."}), 400

    pagination = (
        JournalEntry.query
        .filter_by(user_id=user_id)
        .order_by(JournalEntry.created_at.desc())
        .paginate(page=page, per_page=per_page, error_out=False)
    )

    return jsonify({
        "entries":  [e.to_dict() for e in pagination.items],
        "total":    pagination.total,
        "page":     pagination.page,
        "per_page": pagination.per_page,
        "pages":    pagination.pages,
    }), 200
