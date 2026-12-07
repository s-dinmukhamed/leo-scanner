"""Candidate parameter names for hidden-parameter discovery.

Heavy on the access-control-relevant ones (``userId``, ``studentId`` …) because a
hidden id parameter is the usual way an ownership filter gets bypassed.
"""

from __future__ import annotations

# Identity / object-reference params (the IDOR-relevant ones — listed first).
ID_PARAMS = [
    "id", "ids", "userId", "user_id", "uid", "user", "studentId", "student_id",
    "teacherId", "teacher_id", "parentId", "parent_id", "groupId", "group_id",
    "streamId", "stream_id", "courseId", "course_id", "subjectId", "accountId",
    "account_id", "orderId", "order_id", "paymentId", "payment_id", "ownerId",
    "owner_id", "customerId", "profileId", "objectId", "recordId", "email", "mail",
    "phone", "iin", "username", "login",
    "projectId", "project_id", "teamId", "team_id", "orgId", "org_id",
    "fileId", "file_id", "reportId", "report_id", "invoiceId", "invoice_id",
    "subscriptionId", "subscription_id", "memberId", "member_id",
    "messageId", "message_id", "commentId", "comment_id",
]

# Generic behaviour-changing params.
GENERIC_PARAMS = [
    "page", "size", "limit", "offset", "per_page", "pageSize", "sort", "order",
    "orderBy", "direction", "filter", "q", "query", "search", "term", "keyword",
    "name", "status", "state", "type", "category", "from", "to", "start", "end",
    "startDate", "endDate", "dateFrom", "dateTo", "year", "month", "day", "format",
    "lang", "locale", "fields", "include", "exclude", "expand", "embed", "with",
    "all", "active", "inactive", "deleted", "archived", "enabled", "visible",
    "public", "draft", "role", "roles", "scope", "permission", "admin", "isAdmin",
    "debug", "test", "preview", "raw", "verbose", "full", "details", "count",
    "version", "v", "token", "key", "apikey", "api_key", "callback", "redirect",
    "url", "next", "ref", "source", "channel", "tenant", "org", "organizationId",
]

# SSRF / LFI / open-redirect / file-op params — the ones that convert a hidden
# parameter into a *critical* (fetch an attacker URL, read a server file, redirect off
# to a phishing origin). Absent from the old list, so these classes were unreachable.
SSRF_LFI_PARAMS = [
    "redirect_uri", "redirectUri", "return_url", "returnUrl", "return", "returnTo",
    "continue", "goto", "dest", "destination", "forward", "callbackUrl", "callback_url",
    "file", "filename", "filepath", "path", "folder", "dir", "document", "doc",
    "template", "tpl", "view", "load", "read", "download", "download_url",
    "uri", "link", "src", "target", "host", "domain", "site", "server", "port",
    "proxy", "fetch", "feed", "reference", "resource", "image", "img", "avatar",
    "cmd", "command", "exec", "run", "process",
    "import_url", "export_url", "webhook_url",
    "avatar_url", "icon_url", "logo_url", "banner_url",
    "feed_url", "rss_url", "xml_url",
    "source_url", "github_hostname", "git_url", "repo_url",
]

# Mass-assignment / privilege-escalation params (accepted on a write to elevate the
# caller — the unlock for the mass-assign privesc class).
PRIVESC_PARAMS = [
    "is_admin", "role_id", "roleId", "permissions", "privilege", "level", "access",
    "verified", "is_verified", "email_verified", "confirmed", "approved",
    "is_active", "enabled", "balance", "credit", "amount", "price", "cost",
    "discount", "quota", "owner", "group",
]

WORDLIST: list[str] = list(
    dict.fromkeys(ID_PARAMS + GENERIC_PARAMS + SSRF_LFI_PARAMS + PRIVESC_PARAMS)
)

#: Subset considered "interesting" (likely to enable IDOR / SSRF / LFI / privilege
#: issues). SSRF/LFI/redirect + mass-assign terms are included so ``classify`` surfaces
#: the parameters that most often convert straight to a critical.
INTERESTING = set(ID_PARAMS) | set(PRIVESC_PARAMS) | {
    "role", "roles", "admin", "isAdmin", "scope", "permission", "debug", "all",
    "deleted", "archived", "token", "apikey", "api_key",
    "redirect_uri", "redirectUri", "return_url", "returnUrl", "callbackUrl",
    "callback_url", "url", "uri", "dest", "destination", "continue", "goto",
    "file", "filename", "filepath", "path", "template", "include", "cmd", "command",
    "exec", "host", "proxy", "fetch",
}
