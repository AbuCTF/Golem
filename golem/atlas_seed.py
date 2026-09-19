"""Small primary-source seed set for the Android exploit-pattern atlas.

This is infrastructure validation, not the promised large report corpus. The
larger corpus must be source-attributed, reviewed, deduplicated, and evaluated
with held-out patterns before it is treated as research coverage.
"""

from __future__ import annotations

from golem.atlas import ExploitAtlas, ExploitPattern

ANDROID_RISKS = "https://developer.android.com/privacy-and-security/risks"
OWASP_TESTS = "https://mas.owasp.org/MASTG/tests/"


def _stage(
    identifier: str,
    kind: str,
    summary: str,
    *,
    controlled: bool,
    boundary: str | None,
    static: list[str],
    runtime: list[str],
) -> dict[str, object]:
    return {
        "id": identifier,
        "kind": kind,
        "summary": summary,
        "attacker_controlled": controlled,
        "boundary": boundary,
        "static_signals": static,
        "runtime_probes": runtime,
    }


def _pattern(
    *,
    identifier: str,
    title: str,
    summary: str,
    attacker: str,
    surfaces: list[str],
    preconditions: list[str],
    stages: list[dict[str, object]],
    impact_category: str,
    impact_summary: str,
    evidence: list[str],
    controls: list[str],
    mutants: list[str],
    capabilities: list[str],
    guards: list[str],
    source_title: str,
    source_url: str,
) -> ExploitPattern:
    return ExploitPattern.from_dict(
        {
            "schema_version": 1,
            "id": identifier,
            "revision": 1,
            "title": title,
            "summary": summary,
            "attacker_model": attacker,
            "surfaces": surfaces,
            "preconditions": preconditions,
            "stages": stages,
            "impact_category": impact_category,
            "impact_summary": impact_summary,
            "required_evidence": evidence,
            "controls": controls,
            "mutants": mutants,
            "capabilities": capabilities,
            "false_positive_guards": guards,
            "sources": [
                {"title": source_title, "url": source_url},
                {"title": "OWASP MASTG Android tests", "url": OWASP_TESTS},
            ],
        }
    )


def builtin_patterns() -> tuple[ExploitPattern, ...]:
    return (
        _pattern(
            identifier="android.exported-component-confused-deputy",
            title="Exported component forwards untrusted input into a privileged operation",
            summary="A local application reaches an exported Activity, Service, or Receiver and causes the target UID to perform an operation that the caller could not perform directly.",
            attacker="local_app",
            surfaces=["activity", "service", "receiver"],
            preconditions=[
                "A target component is exported or otherwise reachable cross-UID.",
                "The target does not enforce an adequate caller permission or identity check.",
            ],
            stages=[
                _stage(
                    "external-component",
                    "entry",
                    "An untrusted application invokes the exported component with controlled extras or data.",
                    controlled=True,
                    boundary="cross_uid",
                    static=[
                        "exported component",
                        "intent extras",
                        "missing signature permission",
                    ],
                    runtime=["invoke from separately signed attacker app"],
                ),
                _stage(
                    "privileged-operation",
                    "privileged_sink",
                    "The component performs a private-state, identity, permission, or account operation as the target UID.",
                    controlled=True,
                    boundary="app_uid",
                    static=["sensitive API reachable from component handler"],
                    runtime=["capture before and after target-private state"],
                ),
                _stage(
                    "state-change",
                    "postcondition",
                    "A target-owned state or privileged effect changes only in the attacker case.",
                    controlled=False,
                    boundary="target_private_state",
                    static=[],
                    runtime=["compare attacker, control, and reset snapshots"],
                ),
            ],
            impact_category="unauthorized_action",
            impact_summary="The attacker can make the target application perform a security-sensitive operation with the target application's authority.",
            evidence=["manifest", "slice", "ipc_replay", "control"],
            controls=[
                "Repeat without the attacker-controlled extra.",
                "Invoke from the target UID if needed to establish intended behavior.",
            ],
            mutants=[
                "Protect the component with a signature permission.",
                "Set android:exported to false.",
            ],
            capabilities=[
                "manifest_analysis",
                "static_analysis",
                "ipc_probe",
                "state_differential",
                "evidence_capture",
            ],
            guards=[
                "Exported status alone is not a vulnerability.",
                "The operation must be security-sensitive and cross a caller boundary.",
            ],
            source_title="Permission-based access control to exported components",
            source_url="https://developer.android.com/privacy-and-security/risks/access-control-to-exported-components",
        ),
        _pattern(
            identifier="android.intent-redirection",
            title="Untrusted nested Intent reaches a private or privileged component",
            summary="An application unparcels an attacker-controlled Intent and launches it without constraining its component, data, flags, or granted URI permissions.",
            attacker="local_app",
            surfaces=["activity", "service", "provider"],
            preconditions=[
                "A reachable component accepts a nested or serialized Intent."
            ],
            stages=[
                _stage(
                    "nested-intent",
                    "entry",
                    "The attacker supplies a nested Intent or controls security-relevant fields in a forwarded Intent.",
                    controlled=True,
                    boundary="cross_uid",
                    static=["getParcelableExtra Intent", "Intent.parseUri"],
                    runtime=["send type-correct nested Intent from attacker app"],
                ),
                _stage(
                    "forward",
                    "transform",
                    "The target forwards the Intent without an adequate destination and flag policy.",
                    controlled=True,
                    boundary="target_dispatch",
                    static=[
                        "startActivity",
                        "startService",
                        "bindService",
                        "grant URI flags",
                    ],
                    runtime=["trace resolved component and effective flags"],
                ),
                _stage(
                    "private-target",
                    "privileged_sink",
                    "The forwarded Intent reaches a component or URI capability unavailable to the original caller.",
                    controlled=True,
                    boundary="component_export_boundary",
                    static=["non-exported destination", "content URI grant"],
                    runtime=["observe destination and target-owned effect"],
                ),
                _stage(
                    "redirect-impact",
                    "postcondition",
                    "The private destination performs a concrete action or exposes data in the attacker case.",
                    controlled=False,
                    boundary="target_private_state",
                    static=[],
                    runtime=["compare sanitized and unsanitized controls"],
                ),
            ],
            impact_category="security_boundary_bypass",
            impact_summary="The attacker can reach private functionality or URI grants through the vulnerable application's authority.",
            evidence=["manifest", "slice", "ipc_replay", "runtime_event", "control"],
            controls=[
                "Use the same outer Intent with a benign explicit destination.",
                "Clear grant flags and constrain the destination.",
            ],
            mutants=[
                "Sanitize with an explicit component allowlist.",
                "Reject nested Intents from untrusted callers.",
            ],
            capabilities=[
                "manifest_analysis",
                "static_analysis",
                "ipc_probe",
                "runtime_monitoring",
                "evidence_capture",
            ],
            guards=[
                "Intent forwarding is not vulnerable when destination and grant fields are strictly constrained."
            ],
            source_title="Intent redirection",
            source_url="https://developer.android.com/privacy-and-security/risks/intent-redirection",
        ),
        _pattern(
            identifier="android.webview-origin-to-native-bridge",
            title="Untrusted WebView origin reaches a privileged native bridge",
            summary="Attacker-controlled content executes inside a WebView that exposes a JavaScript or message-channel bridge without sufficient origin and frame restrictions.",
            attacker="remote_content",
            surfaces=["webview", "deep_link"],
            preconditions=[
                "The WebView can load content outside the intended trusted origin set.",
                "A native bridge exposes a security-sensitive operation.",
            ],
            stages=[
                _stage(
                    "content-origin",
                    "entry",
                    "A URL, redirect, iframe, message, or deep link introduces attacker-controlled Web content.",
                    controlled=True,
                    boundary="web_origin",
                    static=[
                        "loadUrl input",
                        "WebViewClient navigation",
                        "allowedOriginRules",
                    ],
                    runtime=[
                        "record top-frame and subframe origins for each navigation"
                    ],
                ),
                _stage(
                    "bridge-dispatch",
                    "trust_boundary",
                    "The WebView dispatches the attacker's JavaScript or message to native code without binding it to the intended origin and frame.",
                    controlled=True,
                    boundary="web_to_native",
                    static=[
                        "addJavascriptInterface",
                        "addWebMessageListener",
                        "WebMessagePort",
                    ],
                    runtime=[
                        "correlate sender origin, frame, bridge method, and arguments"
                    ],
                ),
                _stage(
                    "native-operation",
                    "privileged_sink",
                    "The bridge invokes target-private storage, identity, file, IPC, or account functionality.",
                    controlled=True,
                    boundary="app_uid",
                    static=["bridge method reaches sensitive API"],
                    runtime=["capture native call and security-relevant arguments"],
                ),
                _stage(
                    "bridge-impact",
                    "postcondition",
                    "A concrete target-owned state or data exposure occurs only for the malicious origin/message combination.",
                    controlled=False,
                    boundary="target_private_state",
                    static=[],
                    runtime=["run origin-by-bridge mutation matrix with state reset"],
                ),
            ],
            impact_category="unauthorized_action",
            impact_summary="Remote or injected Web content can exercise native application authority through the exposed bridge.",
            evidence=["source", "slice", "runtime_event", "control"],
            controls=[
                "Load the same message from an explicitly trusted origin.",
                "Remove the bridge while preserving navigation.",
            ],
            mutants=[
                "Constrain navigation and bridge origin rules.",
                "Move the sensitive operation out of the WebView bridge.",
            ],
            capabilities=[
                "static_analysis",
                "runtime_monitoring",
                "webview_origin_trace",
                "state_differential",
                "evidence_capture",
            ],
            guards=[
                "A bridge API or JavaScript-enabled WebView alone is not a vulnerability.",
                "The invoking origin/frame and privileged postcondition must be demonstrated.",
            ],
            source_title="WebView native bridges",
            source_url="https://developer.android.com/privacy-and-security/risks/insecure-webview-native-bridges",
        ),
        _pattern(
            identifier="android.webview-unsafe-file-access",
            title="Attacker-controlled WebView content reads target-accessible files",
            summary="A WebView combines attacker-controlled content or file placement with unsafe file/content access settings and a viable exfiltration path.",
            attacker="remote_content",
            surfaces=["webview", "file"],
            preconditions=[
                "The WebView enables relevant file or universal file URL access.",
                "The attacker can influence loaded content, navigation, or a readable local file.",
            ],
            stages=[
                _stage(
                    "untrusted-document",
                    "entry",
                    "The attacker controls a document or navigation loaded into the WebView.",
                    controlled=True,
                    boundary="web_origin",
                    static=[
                        "file URL input",
                        "external file path",
                        "untrusted loadUrl",
                    ],
                    runtime=["record final URL and document origin"],
                ),
                _stage(
                    "file-policy",
                    "trust_boundary",
                    "Unsafe WebSettings allow the document to reach file or content resources outside its intended origin.",
                    controlled=True,
                    boundary="web_to_filesystem",
                    static=[
                        "allowFileAccess",
                        "allowUniversalAccessFromFileURLs",
                        "allowContentAccess",
                    ],
                    runtime=["trace requested local resources and WebSettings values"],
                ),
                _stage(
                    "private-file",
                    "privileged_sink",
                    "The WebView reads a sensitive resource using the target application's filesystem authority.",
                    controlled=True,
                    boundary="app_uid",
                    static=["private path construction", "file scheme load"],
                    runtime=["use harmless marker file and record read attempt"],
                ),
                _stage(
                    "file-observation",
                    "postcondition",
                    "The attacker-controlled document observes or transmits the harmless private marker only in the unsafe configuration.",
                    controlled=False,
                    boundary="data_confidentiality",
                    static=[],
                    runtime=["compare safe settings and trusted-content controls"],
                ),
            ],
            impact_category="sensitive_data_access",
            impact_summary="Attacker-controlled Web content may read data accessible to the application process.",
            evidence=["source", "runtime_event", "network_trace", "control"],
            controls=[
                "Disable file and content access while keeping the same document.",
                "Load a trusted fixed document under the same settings.",
            ],
            mutants=[
                "Use WebViewAssetLoader.",
                "Disable unsafe file URL and universal access settings.",
            ],
            capabilities=[
                "static_analysis",
                "runtime_monitoring",
                "webview_origin_trace",
                "network_capture",
                "evidence_capture",
            ],
            guards=[
                "Unsafe settings without attacker-controlled content and a readable sensitive resource do not establish impact."
            ],
            source_title="WebViews unsafe file inclusion",
            source_url="https://developer.android.com/privacy-and-security/risks/webview-unsafe-file-inclusion",
        ),
        _pattern(
            identifier="android.dynamic-code-substitution",
            title="Untrusted code artifact is loaded with application authority",
            summary="The application loads executable code from a location or transport an attacker can modify without a trustworthy integrity decision.",
            attacker="local_app",
            surfaces=["dynamic_code", "file", "network"],
            preconditions=[
                "The application dynamically loads code outside its immutable APK.",
                "The attacker can replace or modify the selected artifact before loading.",
            ],
            stages=[
                _stage(
                    "code-artifact",
                    "entry",
                    "The attacker controls or replaces a code artifact selected by the application.",
                    controlled=True,
                    boundary="artifact_integrity",
                    static=["external or downloaded dex/jar/apk path"],
                    runtime=["record artifact path, owner, and digest before load"],
                ),
                _stage(
                    "loader",
                    "privileged_sink",
                    "A class loader or native loader executes the artifact without a binding integrity check.",
                    controlled=True,
                    boundary="code_to_app_uid",
                    static=["DexClassLoader", "PathClassLoader", "System.load"],
                    runtime=["trace selected digest and loader invocation"],
                ),
                _stage(
                    "code-effect",
                    "postcondition",
                    "A harmless marker proves substituted code executed with the target application's authority.",
                    controlled=False,
                    boundary="app_uid",
                    static=[],
                    runtime=["compare signed, modified, and missing-artifact controls"],
                ),
            ],
            impact_category="code_execution",
            impact_summary="An attacker who can replace the artifact can execute code with the permissions and authenticated state of the application.",
            evidence=["source", "runtime_event", "filesystem_diff", "control"],
            controls=[
                "Change the artifact without changing the trusted digest.",
                "Move the artifact to target-private storage and repeat.",
            ],
            mutants=[
                "Verify an authenticated digest before loading.",
                "Package the code inside the signed application artifact.",
            ],
            capabilities=[
                "static_analysis",
                "dynamic_code_trace",
                "runtime_monitoring",
                "state_differential",
                "evidence_capture",
            ],
            guards=[
                "Dynamic loading from a target-private, integrity-bound source is not equivalent to attacker-controlled substitution."
            ],
            source_title="Dynamic code loading",
            source_url="https://developer.android.com/privacy-and-security/risks/dynamic-code-loading",
        ),
        _pattern(
            identifier="android.deep-link-authorization-confusion",
            title="Untrusted deep link reaches an authenticated operation without reauthorization",
            summary="A deep-link handler treats attacker-controlled route parameters as authorization and reaches sensitive state using an existing authenticated session.",
            attacker="remote_content",
            surfaces=["deep_link", "activity", "authentication"],
            preconditions=[
                "A deep link is externally reachable.",
                "The victim application already holds an authenticated session or privileged local state.",
            ],
            stages=[
                _stage(
                    "deep-link",
                    "entry",
                    "The attacker controls the URI route, query, or fragment delivered to the application.",
                    controlled=True,
                    boundary="external_uri",
                    static=["VIEW intent filter", "getData URI parsing"],
                    runtime=["launch exact URI from a separate caller"],
                ),
                _stage(
                    "route-dispatch",
                    "transform",
                    "The application maps URI parameters into an internal authenticated action without binding them to an authorization decision.",
                    controlled=True,
                    boundary="navigation_to_session",
                    static=["route parameter to sensitive operation"],
                    runtime=["correlate URI values with resulting action arguments"],
                ),
                _stage(
                    "authenticated-action",
                    "privileged_sink",
                    "The application performs the action with existing session or account authority.",
                    controlled=True,
                    boundary="authenticated_session",
                    static=["authenticated API or private state mutation"],
                    runtime=["capture harmless authenticated request or state change"],
                ),
                _stage(
                    "authorization-impact",
                    "postcondition",
                    "The controlled URI produces a concrete action that the victim did not independently authorize.",
                    controlled=False,
                    boundary="account_state",
                    static=[],
                    runtime=[
                        "compare logged-out, confirmation, and parameter-mutant controls"
                    ],
                ),
            ],
            impact_category="unauthorized_action",
            impact_summary="An attacker can induce an authenticated application action by delivering a crafted URI to the victim.",
            evidence=["manifest", "slice", "runtime_event", "network_trace", "control"],
            controls=[
                "Repeat while logged out.",
                "Require an explicit confirmation and repeat.",
                "Mutate one route parameter at a time.",
            ],
            mutants=[
                "Reauthorize at the sensitive operation.",
                "Use verified App Links and strict route validation.",
            ],
            capabilities=[
                "manifest_analysis",
                "static_analysis",
                "ui_automation",
                "runtime_monitoring",
                "network_capture",
                "state_differential",
                "evidence_capture",
            ],
            guards=[
                "Opening an authenticated screen is not equivalent to performing an unauthorized action.",
                "The user-interaction and session preconditions must be reported.",
            ],
            source_title="Unsafe use of deep links",
            source_url="https://developer.android.com/privacy-and-security/risks/unsafe-use-of-deeplinks",
        ),
        _pattern(
            identifier="android.mutable-pending-intent-capability-confusion",
            title="Attacker mutates a delegated PendingIntent into a privileged action",
            summary="A mutable or insufficiently constrained PendingIntent crosses an application boundary and lets its recipient alter fields that select a privileged target or operation.",
            attacker="local_app",
            surfaces=["pending_intent", "activity", "service", "receiver"],
            preconditions=[
                "The attacker can receive, intercept, or otherwise obtain the PendingIntent.",
                "The creator UID has authority unavailable to the attacker.",
            ],
            stages=[
                _stage(
                    "delegated-token",
                    "entry",
                    "The target exposes a PendingIntent capability to an untrusted application.",
                    controlled=False,
                    boundary="cross_uid",
                    static=["PendingIntent returned through IPC or notification"],
                    runtime=["capture creator, recipient, type, and flags"],
                ),
                _stage(
                    "fill-in-mutation",
                    "transform",
                    "The attacker supplies fill-in fields that were not fixed by the creator.",
                    controlled=True,
                    boundary="delegated_intent",
                    static=["mutable PendingIntent", "implicit base Intent"],
                    runtime=["vary component, action, data, and extras independently"],
                ),
                _stage(
                    "creator-authority",
                    "privileged_sink",
                    "Android dispatches the mutated operation with the creator's delegated identity or grants.",
                    controlled=True,
                    boundary="creator_uid",
                    static=["PendingIntent.send", "URI grant flags"],
                    runtime=["trace resolved destination and effective grant"],
                ),
                _stage(
                    "delegated-impact",
                    "postcondition",
                    "The attacker obtains a concrete action or data capability unavailable under its own UID.",
                    controlled=False,
                    boundary="privileged_state",
                    static=[],
                    runtime=["compare immutable and explicit-intent controls"],
                ),
            ],
            impact_category="security_boundary_bypass",
            impact_summary="The attacker can redirect a delegated application capability into a privileged operation chosen beyond the creator's intended scope.",
            evidence=["manifest", "slice", "ipc_replay", "runtime_event", "control"],
            controls=[
                "Repeat with an immutable token.",
                "Repeat with an explicit base Intent and the same fill-in fields.",
            ],
            mutants=[
                "Use FLAG_IMMUTABLE when mutation is unnecessary.",
                "Use an explicit Intent and constrain permitted fill-in fields.",
            ],
            capabilities=[
                "static_analysis",
                "ipc_probe",
                "pending_intent_trace",
                "state_differential",
                "evidence_capture",
            ],
            guards=[
                "Mutability alone is not a vulnerability; the attacker must obtain the token and widen a real delegated capability."
            ],
            source_title="Pending intents",
            source_url="https://developer.android.com/privacy-and-security/risks/pending-intent",
        ),
        _pattern(
            identifier="android.content-provider-sql-injection",
            title="Untrusted ContentProvider query structure reaches raw SQL",
            summary="An exported or URI-granted ContentProvider concatenates attacker-controlled projection, selection, sort, or path data into SQL and exposes target-owned records or mutations.",
            attacker="local_app",
            surfaces=["provider", "database"],
            preconditions=[
                "The attacker can query or mutate the provider directly or through a URI grant.",
                "At least one structural query field reaches an unparameterized SQL operation.",
            ],
            stages=[
                _stage(
                    "provider-query",
                    "entry",
                    "The attacker supplies provider URI or query structure across the UID boundary.",
                    controlled=True,
                    boundary="cross_uid",
                    static=["exported ContentProvider", "grantUriPermissions"],
                    runtime=["send typed provider request from the fixture app"],
                ),
                _stage(
                    "sql-construction",
                    "transform",
                    "The provider embeds controlled structure into SQL rather than binding it as data.",
                    controlled=True,
                    boundary="provider_to_database",
                    static=["rawQuery", "execSQL", "string-built selection or sort"],
                    runtime=["mutate one SQL structural field while preserving types"],
                ),
                _stage(
                    "target-database",
                    "privileged_sink",
                    "The resulting statement executes against a database readable or writable by the target UID.",
                    controlled=True,
                    boundary="target_private_database",
                    static=["SQLiteDatabase query or mutation"],
                    runtime=["record bounded row metadata or private-state delta"],
                ),
                _stage(
                    "database-impact",
                    "postcondition",
                    "The attacker reads or changes a record outside the provider's intended query policy.",
                    controlled=False,
                    boundary="target_private_state",
                    static=[],
                    runtime=["compare parameterized, unauthorized, and reset controls"],
                ),
            ],
            impact_category="sensitive_data_access",
            impact_summary="The attacker can bypass a provider's intended record boundary and access target-owned database content.",
            evidence=["manifest", "slice", "ipc_replay", "database_diff", "control"],
            controls=[
                "Repeat with an equivalent benign parameter value.",
                "Repeat against a parameterized or projection-allowlisted mutant.",
            ],
            mutants=[
                "Bind values and reject unrecognized projection and sort columns.",
                "Enforce per-record authorization before the database operation.",
            ],
            capabilities=[
                "manifest_analysis",
                "static_analysis",
                "ipc_probe",
                "state_differential",
                "evidence_capture",
            ],
            guards=[
                "A raw SQL API is not enough; attacker control, provider reachability, and unauthorized records must all be shown."
            ],
            source_title="SQL injection",
            source_url="https://developer.android.com/privacy-and-security/risks/sql-injection",
        ),
        _pattern(
            identifier="android.untrusted-object-deserialization",
            title="Untrusted serialized object reaches a dangerous deserialization gadget",
            summary="Attacker-controlled serialized or parcelled data crosses an application boundary and materializes a dangerous object graph before type and semantic validation.",
            attacker="local_app",
            surfaces=["serialization", "activity", "service", "deep_link"],
            preconditions=[
                "A reachable parser or Android component accepts attacker-controlled serialized data.",
                "A concrete gadget or application side effect is reachable during decoding or later use.",
            ],
            stages=[
                _stage(
                    "serialized-input",
                    "entry",
                    "The attacker delivers controlled bytes, extras, or nested objects to the target.",
                    controlled=True,
                    boundary="untrusted_serialized_data",
                    static=["Serializable", "Parcelable extras", "ObjectInputStream"],
                    runtime=[
                        "deliver a type-correct benign object and one bounded mutant"
                    ],
                ),
                _stage(
                    "object-materialization",
                    "transform",
                    "The target materializes classes or fields before enforcing an allowlist and semantic policy.",
                    controlled=True,
                    boundary="parser_to_object_graph",
                    static=["readObject", "readParcelable", "Bundle unparcel"],
                    runtime=[
                        "trace resolved classes and the first side-effecting callback"
                    ],
                ),
                _stage(
                    "gadget-effect",
                    "privileged_sink",
                    "A concrete gadget invokes code, loads content, or mutates state with target authority.",
                    controlled=True,
                    boundary="app_uid",
                    static=["deserialization callback to sensitive API"],
                    runtime=["capture the smallest harmless target-owned effect"],
                ),
                _stage(
                    "deserialization-impact",
                    "postcondition",
                    "The controlled graph produces a reproducible security effect absent from allowlisted and wrong-type controls.",
                    controlled=False,
                    boundary="target_private_state",
                    static=[],
                    runtime=["reset and compare allowlisted and malformed controls"],
                ),
            ],
            impact_category="code_execution",
            impact_summary="A concrete gadget chain can execute attacker-selected behavior with the application's authority.",
            evidence=["slice", "runtime_event", "crash", "control"],
            controls=[
                "Repeat with an allowlisted expected class.",
                "Repeat with the same outer container but without the gadget fields.",
            ],
            mutants=[
                "Use a simple schema with strict type allowlisting before semantic use.",
                "Avoid native object deserialization across trust boundaries.",
            ],
            capabilities=[
                "static_analysis",
                "deserialization_trace",
                "runtime_monitoring",
                "state_differential",
                "evidence_capture",
            ],
            guards=[
                "Deserialization APIs or crashes alone do not establish code execution.",
                "The report must identify the reachable gadget and concrete postcondition.",
            ],
            source_title="Unsafe deserialization",
            source_url="https://developer.android.com/privacy-and-security/risks/unsafe-deserialization",
        ),
        _pattern(
            identifier="android.archive-path-traversal-overwrite",
            title="Untrusted archive entry escapes the extraction directory",
            summary="An application extracts attacker-controlled archive names without canonical confinement, allowing a file to be created or replaced outside the intended directory.",
            attacker="remote_network",
            surfaces=["archive", "file", "dynamic_code"],
            preconditions=[
                "The attacker controls an archive consumed by the application.",
                "The target extracts entry names into a writable directory without canonical containment.",
            ],
            stages=[
                _stage(
                    "archive-entry",
                    "entry",
                    "The attacker supplies an archive containing a bounded traversal entry.",
                    controlled=True,
                    boundary="untrusted_archive",
                    static=["ZipInputStream", "ZipFile entry names"],
                    runtime=[
                        "use a harmless marker entry aimed outside the extraction root"
                    ],
                ),
                _stage(
                    "path-join",
                    "transform",
                    "The target joins the entry name to the extraction root without canonical containment.",
                    controlled=True,
                    boundary="archive_to_filesystem",
                    static=["File destination with ZipEntry.getName"],
                    runtime=["trace canonical destination before write"],
                ),
                _stage(
                    "target-file-write",
                    "privileged_sink",
                    "The target UID writes the entry at an attacker-selected path outside the extraction root.",
                    controlled=True,
                    boundary="app_writable_filesystem",
                    static=["FileOutputStream", "Files.copy"],
                    runtime=["record confined before and after file hashes"],
                ),
                _stage(
                    "overwrite-impact",
                    "postcondition",
                    "A harmless marker appears outside the root or replaces a security-relevant target file.",
                    controlled=False,
                    boundary="target_private_state",
                    static=[],
                    runtime=["compare sanitized-name and clean-snapshot controls"],
                ),
            ],
            impact_category="sensitive_data_modification",
            impact_summary="The attacker can create or replace files writable by the target outside the intended extraction directory, with impact determined by the reachable destination.",
            evidence=["slice", "filesystem_diff", "control"],
            controls=[
                "Repeat with the traversal segments removed.",
                "Repeat after enforcing canonical destination containment.",
            ],
            mutants=[
                "Reject absolute and traversal entry names.",
                "Verify every canonical destination remains below the canonical extraction root.",
            ],
            capabilities=[
                "static_analysis",
                "archive_probe",
                "state_differential",
                "evidence_capture",
            ],
            guards=[
                "A traversal-shaped entry is not enough; extraction reachability and an out-of-root write must be demonstrated.",
                "Do not claim code execution unless the overwritten file is actually loaded as code.",
            ],
            source_title="Zip path traversal",
            source_url="https://developer.android.com/privacy-and-security/risks/zip-path-traversal",
        ),
    )


def builtin_atlas() -> ExploitAtlas:
    return ExploitAtlas(builtin_patterns())
