"""
Plain-English names for permissions and host patterns.

Used by the report view model for "What it can do". The score-based section
text that lived here was removed in phase 7 (docs/scoring/decision-table-migration.md,
step 7.3): section texts are worded from the decision table's assessments
(core/layer_text.py).
"""


class LayerHumanizer:
    """Plain-English names for permissions and host patterns."""

    # Permission mappings to plain English
    PERMISSION_EXPLANATIONS = {
        "cookies": "can read site cookies",
        "storage": "can store data locally", 
        "webRequest": "can monitor network requests",
        "webRequestBlocking": "can intercept/modify network requests",
        "activeTab": "can access current tab information",
        "tabs": "can access all browser tabs",
        "history": "can read browsing history",
        "bookmarks": "can read bookmarks",
        "webNavigation": "can monitor page navigation",
        "proxy": "can modify proxy settings",
        "background": "runs continuously in background",
        "contextMenus": "can add menu items",
        "notifications": "can show notifications",
        "clipboardWrite": "can write to clipboard",
        "clipboardRead": "can read clipboard",
        "geolocation": "can access location",
        "webcamAccess": "can access camera",
        "microphoneAccess": "can access microphone",
        "nativeMessaging": "can communicate with desktop apps",
        "downloads": "can access/modify downloads",
        "management": "can manage other extensions",
        "debugger": "can debug pages/extensions",
    }

    # Host pattern mappings
    HOST_EXPLANATIONS = {
        "<all_urls>": "runs on all websites",
        "*://*/*": "runs on all websites", 
        "https://*/*": "runs on all HTTPS websites",
        "http://*/*": "runs on all HTTP websites",
        "file:///*": "can access local files",
    }
