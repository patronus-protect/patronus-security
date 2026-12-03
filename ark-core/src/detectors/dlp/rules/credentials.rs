// SPDX-License-Identifier: MIT OR Apache-2.0
//! Generic credentials: tokens, credential assignments, auth headers,
//! cookies and connection strings.
use super::{auth_url, connection, http_auth, likeness, structure, ConfigKey, ProviderKey};
use crate::detectors::dlp::dlp::{DlpPattern, RuleMeta, SecretSubtype};
use crate::detectors::score::ValidatorStrength;
use crate::detectors::validators::{base64_decode, Base64Kind};

// K05: the key parts of the generic key-bound rules. The rule regexes start
// with them, and config lines (`dlp::config_keys`) bind a value through the
// same key grammar.

/// `dlp_env_var_secret`: an upper-case variable name ending in a credential
/// noun (`DB_PASSWORD`, `SERVICE_API_TOKEN`).
macro_rules! env_key {
    () => {
        r"(?-i:[A-Z][A-Z0-9]*[_\-](?:SECRET(?:[_\-]ACCESS)?[_\-]?KEY|SECRET|PASSWORD|PASSWD|PASSWORT|KENNWORT|GEHEIMNIS|TOKEN|API[_\-]?KEY))"
    };
}

/// `dlp_password_assignment`: a password noun; the key gate reads a
/// compound or camelCase prefix before it.
macro_rules! password_key {
    () => {
        r"(?i)(?:password|passwort|passwd|kennwort|pwd)(?-u:\b)"
    };
}

/// `dlp_generic_credential_assignment`: an API key, token or secret noun.
macro_rules! generic_key {
    () => {
        r"(?i)(?:api[ _-]?key|access[ _-]?token|refresh[ _-]?token|auth[ _-]?token|client[ _-]?secret|encryption[ _-]?key|master[ _-]?key|api[ _-]?schl(?:ü|ue)ssel|zugangstoken|geheimnis|verschl(?:ü|ue)sselungsschl(?:ü|ue)ssel|secret|token)(?-u:\b)"
    };
}

/// G02: secret-like nouns that `dlp_generic_credential_assignment` binds
/// only in a config document (`config_keys::is_config_document`): its regex
/// does not take them, so object literals, kwargs and fields in program
/// source keep the base behaviour.
macro_rules! config_document_key {
    () => {
        r"(?i)(?:credentials?|private[ _-]?key|secret[ _-]?key|signing[ _-]?key|passphrase|zugangsdaten|anmeldedaten|privater?[ _-]?schl(?:ü|ue)ssel|geheimer?[ _-]?schl(?:ü|ue)ssel)(?-u:\b)"
    };
}

/// `dlp_csrf_token`: the token's key; T23: SQL key fields bind through it.
macro_rules! csrf_key {
    () => {
        r"(?i)(?:X-CSRF-Token|X-XSRF-Token|csrf[ _-]?token|xsrf[ _-]?token)(?-u:\b)"
    };
}

/// `dlp_csrf_token`: the token value.
macro_rules! csrf_value {
    () => {
        r"[A-Za-z0-9._~+/%=-]{8,}"
    };
}

/// T23: the key field of a SQL settings row that binds the next field
/// (`dlp::sql_rows::key_field_values`) to `dlp_csrf_token`.
pub(super) const CSRF_SQL_KEY: ProviderKey = ProviderKey {
    key: csrf_key!(),
    value: csrf_value!(),
};

/// G-PROSE (G06): a value handed over after a credential noun in a chat,
/// ticket or mail ([`prose_handover`]), at the end of its line, optionally
/// after a user name and ` / `.
macro_rules! prose_value {
    () => {
        concat!(
            prose_handover!(),
            r"(?:[^\s:/]{1,64}[ \t]+/[ \t]+)?",
            prose_value_end!(),
        )
    };
}

/// G-PROSE: the value at the end of its line. It holds no quote, bracket,
/// `|`, `:`, `/` or `\` and does not end with sentence punctuation.
macro_rules! prose_value_end {
    () => {
        r#"([^\s"'`<>()\[\]{}|:/\\]{7,99}[^\s"'`<>()\[\]{}|:/\\.,;])[ \t]*\r?(?m:$)"#
    };
}

/// K05: how config lines bind a value to a generic key-bound rule: its key
/// grammar and the value lengths of its regex.
pub(super) fn config_key(rule_id: &str) -> Option<ConfigKey> {
    let (pattern, document_pattern, whole, min_len, max_len) = match rule_id {
        "dlp_env_var_secret" => (env_key!(), None, true, 8, None),
        "dlp_password_assignment" => (password_key!(), None, false, 4, Some(150)),
        "dlp_generic_credential_assignment" => (
            generic_key!(),
            Some(config_document_key!()),
            false,
            8,
            Some(150),
        ),
        _ => return None,
    };
    Some(ConfigKey {
        pattern,
        document_pattern,
        whole,
        min_len,
        max_len,
    })
}

pub(super) const RULES: &[DlpPattern] = &[
    // ── Generische Credential-Patterns ───────────────────────────────────────
    DlpPattern {
        name: "dlp_jwt_token",
        // F07: the signature may be empty for an unsecured token (alg none).
        pattern: r"(?P<anchor_1>ey[a-zA-Z0-9_\-=]{10,}\.){2}(?:[a-zA-Z0-9_\-=]{10,})?",
        entity_group: "SECRET_TOKEN",
        validator: Some(structure::is_jwt_token),
        span_group: None,
        base_score: 45,
        meta: RuleMeta::new(ValidatorStrength::Structure, "gitleaks:jwt", &["ey"])
            .with_min_entropy(3.0)
            .with_boundary("-")
            .with_subtype(SecretSubtype::AccessToken),
    },
    DlpPattern {
        name: "dlp_credential_in_url",
        // T16: also after `&amp;` and `&#38;` in XML/HTML attributes.
        pattern: concat!(
            r"(?i)",
            query_separator!(),
            r#"(?:password|passwd|passwort|kennwort|secret|geheimnis|token|apikey|api_key|api-key)=([^\\\s&"'\]},]{4,})"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 25,
        meta: RuleMeta::new(
            ValidatorStrength::None,
            "ark",
            &["passw", "kennwort", "secret", "geheimnis", "token", "api"],
        )
        .with_subtype(SecretSubtype::AuthUrl)
        .with_context_gate(auth_url::is_credential_parameter),
    },
    DlpPattern {
        name: "dlp_auth_url_token",
        // G09: the token of an auth URL: OAuth implicit/redirect parameters
        // (`#access_token=`, `?code=` with `state` or a callback path), reset,
        // magic-link, invitation and confirmation tokens as query parameter or
        // path segment (`/reset-password/<token>`, `/invite/accept/<token>`).
        pattern: concat!(
            r"(?i)(?:[#?&](?:access_token|id_token|refresh_token|reset_token|reset_password_token",
            r"|password_reset_token|magic_token|login_token|invite_token|invitation_token",
            r"|confirmation_token|verification_token|code)=([A-Za-z0-9._~+/%=-]{15,511}[A-Za-z0-9_~+/%=-])",
            r"|/(?:reset[-_]?password|password[-_]?reset|passwort[-_]?zur(?:ue|ü)cksetzen|magic[-_]?link|magic",
            r"|invite|invitations?|einladung(?:en)?|verify[-_]?email|confirm[-_]?email)",
            r"(?:/[a-z]{1,16})?/([A-Za-z0-9_-]{20,128}))",
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 25,
        meta: RuleMeta::new(
            ValidatorStrength::None,
            "https://www.rfc-editor.org/rfc/rfc6749#section-4.2.2",
            &[
                "token",
                "code",
                "reset",
                "passwort",
                "magic",
                "invit",
                "einladung",
                "verify",
                "confirm",
            ],
        )
        .with_subtype(SecretSubtype::AuthUrl)
        .with_value_gate(auth_url::is_auth_url_token),
    },
    DlpPattern {
        name: "dlp_otp_secret",
        // G08: the Base32 seed of an otpauth:// key URI (`secret=`, also
        // after `&amp;`) and an upper-case seed after a TOTP/OTP/2FA/MFA
        // secret, seed or key name, in prose up to 40 characters before the
        // `:` (`2FA-Schlüssel für den Notfallzugang: …`).
        pattern: concat!(
            r#"(?i)otpauth://(?:totp|hotp)/[^\s?"'<>]{0,200}\?(?:[^\s"'<>#]{0,400}?[&;])?secret=([A-Za-z2-7]{16,128}={0,6})"#,
            r"|(?:totp|otp|2fa|mfa|authenticator)[ _-]?(?:secret|seed|key|schl(?:ü|ue)ssel)(?-u:\b)",
            r#"(?:\\?["']\]?|[ \t][^\r\n:="'<>]{1,40}?)?\s*(?::|=>|=)\s*(?:\\?["'])?(?-i:([A-Z2-7]{16,128}={0,6}))"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 30,
        meta: RuleMeta::new(
            ValidatorStrength::Structure,
            "https://github.com/google/google-authenticator/wiki/Key-Uri-Format",
            &["otp", "2fa", "mfa", "authenticator"],
        )
        .with_subtype(SecretSubtype::OtpSecret)
        .with_value_gate(auth_url::is_otp_secret),
    },
    DlpPattern {
        name: "dlp_env_var_secret",
        // F-GEN2 (T08): `KEY=value`, `KEY = "value"`, `export KEY='value'`,
        // `ENV KEY="value"` and YAML/compose `KEY: "value"`; the value without
        // its quotes, a bare value without a trailing `;`/`,`. After `:` a bare
        // value is the rest of the line. Escaped quotes (`KEY=\"value\"` in
        // serialized source or logs) delimit the value like plain ones. A `;`
        // before a path (`;./bin/run`, `;/usr/bin/x`, `;~/x`) ends a bare value
        // as a shell command separator; any other `;` belongs to it.
        pattern: concat!(
            env_key!(),
            r#"(?:[ \t]*=[ \t]*(?:"([^"\r\n]{8,})"|'([^'\r\n]{8,})'"#,
            r#"|\\"([^"\\\r\n]{8,})\\"|\\'([^'\\\r\n]{8,})\\'"#,
            r#"|((?:[^\s"'`;]|;[^\s"'`;./~]){7,}[^\s"'`;,]))"#,
            r#"|:[ \t]+(?:"([^"\r\n]{8,})"|'([^'\r\n]{8,})'"#,
            r#"|\\"([^"\\\r\n]{8,})\\"|\\'([^'\\\r\n]{8,})\\'"#,
            r#"|([^\s"'`#]{7,}[^\s"'`;,#])[ \t]*\r?(?m:$)))"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::None,
            "ark",
            &["secret", "passw", "kennwort", "geheimnis", "token", "api"],
        )
        .with_subtype(SecretSubtype::GenericSecret)
        .with_value_gate(likeness::is_env_value),
    },
    // ── Generic credential assignments ────────────────────────────────────
    DlpPattern {
        name: "dlp_password_assignment",
        // F-GEN2 (T04): a quoted value runs to its closing quote (spaces,
        // `;`, `,`, `}` inside), a bare value or an unclosed quote stops at them.
        // A bare value does not end with a full stop: `password is <value>.`
        // ends a sentence (a `.` inside the value stays).
        // T09: compound and camelCase keys, quoted and escaped keys and values,
        // `=>`, subscripts, typed declarations and XML `key`/`value` attributes.
        pattern: concat!(
            password_key!(),
            "(?:",
            xml_value_attribute!(),
            "|",
            key_suffix!(),
            r"(?:=>|=|:|(?-u:\bis\b|\bist\b|\blautet\b)))\s*",
            r#"(?:\\"([^"\\\r\n]{4,150})\\"|"([^"\r\n]{4,150})"|'([^'\r\n]{4,150})'|["']?([^\s"';,}\]]{3,149}[^\s"';,}\].]))"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::None,
            "ark",
            &["passw", "kennwort", "pwd"],
        )
        .with_subtype(SecretSubtype::Password)
        .with_value_gate(likeness::is_assignment_value)
        .with_key_gate(likeness::is_assignment_key),
    },
    DlpPattern {
        name: "dlp_generic_credential_assignment",
        // The value as in `dlp_password_assignment`.
        pattern: concat!(
            generic_key!(),
            "(?:",
            xml_value_attribute!(),
            "|",
            key_suffix!(),
            r"(?:=>|=|:|(?-u:\bis\b|\bist\b|\blautet\b)))\s*",
            r#"(?:\\"([^"\\\r\n]{8,150})\\"|"([^"\r\n]{8,150})"|'([^'\r\n]{8,150})'|["']?([^\s"';,}\]]{7,149}[^\s"';,}\].]))"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 30,
        meta: RuleMeta::new(
            ValidatorStrength::None,
            "ark",
            &["api", "token", "secret", "key", "schl", "geheimnis"],
        )
        .with_subtype(SecretSubtype::GenericSecret)
        .with_value_gate(likeness::is_assignment_value)
        .with_key_gate(likeness::is_credential_key),
    },
    DlpPattern {
        name: "dlp_prose_password",
        // G-PROSE (G06): `Wie lautet das Datenbank-Passwort?` and the value
        // in the reply, `password for the job:` and the value below it,
        // `Zugangsdaten: user / value`.
        pattern: concat!(
            r"(?i)(?:(?:passw(?:or)?ds?|passw(?:o|ö)rter|passwort|kennw(?:o|ö)rter|kennwort|passphrase)",
            prose_value!(),
            // `Zugangsdaten`/`credentials` cover any value: a password only
            // as `user / password` on the noun's line.
            r"|(?:zugangsdaten|credentials)(?-u:\b)[^\r\n]{0,80}?:[ \t]*[^\s:/]{1,64}[ \t]+/[ \t]+",
            prose_value_end!(),
            ")",
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 30,
        meta: RuleMeta::new(
            ValidatorStrength::None,
            "ark",
            &[
                "passw",
                "kennw",
                "passphrase",
                "zugangsdaten",
                "credentials",
            ],
        )
        .with_subtype(SecretSubtype::Password)
        .with_value_gate(likeness::is_prose_value)
        .with_key_gate(likeness::is_prose_password_key),
    },
    DlpPattern {
        name: "dlp_prose_secret",
        // G-PROSE (G06): the same handover after a secret, token or API key
        // noun (`client secret`, `Dienst-Secret`, `access token`).
        pattern: concat!(
            r"(?i)(?:secret|token|api[ _-]?key|api-?schl(?:ü|ue)ssel)",
            prose_value!(),
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 30,
        meta: RuleMeta::new(ValidatorStrength::None, "ark", &["secret", "token", "api"])
            .with_subtype(SecretSubtype::GenericSecret)
            .with_value_gate(likeness::is_prose_value)
            .with_key_gate(likeness::is_prose_secret_key),
    },
    DlpPattern {
        name: "dlp_bearer_token",
        // F-HTTP: `Bearer <b64token>` (RFC 6750) wherever it stands: in a
        // header line, under `authorization` keys of env/JSON/YAML/TOML/code,
        // in logs and alone in chats and mails. The token proves itself
        // (`http_auth::is_bearer_token`); it does not end with a dot.
        pattern: r"(?i)(?-u:\b)Bearer\s+([A-Za-z0-9._~+/-]*[A-Za-z0-9_~+/-]=*)",
        entity_group: "SECRET_TOKEN",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::Format,
            "https://www.rfc-editor.org/rfc/rfc6750#section-2.1",
            &["bearer"],
        )
        .with_subtype(SecretSubtype::AccessToken)
        .with_value_gate(http_auth::is_bearer_token),
    },
    DlpPattern {
        name: "dlp_basic_auth",
        // F-HTTP: `Basic <base64>` (RFC 7617) wherever it stands; the base64
        // must decode to `user-id:password` (`http_auth::is_basic_credentials`).
        pattern: r"(?i)(?-u:\b)Basic\s+([A-Za-z0-9+/]{8,}={0,2})",
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::Structure,
            "https://www.rfc-editor.org/rfc/rfc7617#section-2",
            &["basic"],
        )
        .with_subtype(SecretSubtype::Password)
        .with_value_gate(http_auth::is_basic_credentials),
    },
    DlpPattern {
        name: "dlp_signed_url_signature",
        // F12, T16: also after `&amp;` and `&#38;` in XML/HTML attributes.
        pattern: concat!(
            r"(?i)",
            query_separator!(),
            r"(?:X-Amz-Signature|X-Goog-Signature|Signature|sig)=([A-Fa-f0-9]{16,}|[A-Za-z0-9_~+/%=-]{20,})",
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 25,
        meta: RuleMeta::new(
            ValidatorStrength::None,
            "https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html",
            &["sig"],
        )
        .with_subtype(SecretSubtype::Signature)
        .with_context_gate(auth_url::has_signed_url_structure),
    },
    DlpPattern {
        name: "dlp_session_cookie",
        // F-HTTP: generic session names (`session`, `sessionid`, `sid`) only
        // in a `Cookie:`/`Set-Cookie:` line; the session cookies of servers
        // and frameworks (`JSESSIONID`, `PHPSESSID`, `ASP.NET_SessionId`,
        // `connect.sid`, `laravel_session`) and `__Host-`/`__Secure-` names
        // anywhere, as `name=value` or a quoted key and value
        // (`"JSESSIONID": "…"`, `'laravel_session' => '…'`). The value does
        // not end with a dot and must look issued (`http_auth::is_session_id`).
        pattern: concat!(
            r"(?i)(?:(?-u:\b)(?:Cookie|Set-Cookie)\s*:[^\r\n]{0,200}?(?-u:\b)(?:sessionid|session_id|session|sid)",
            r"|(?-u:\b)(?:JSESSIONID|PHPSESSID|ASP\.NET_SessionId|connect\.sid|laravel_session|__Host-[A-Za-z0-9_.-]{1,64}|__Secure-[A-Za-z0-9_.-]{1,64}))",
            r#"(?:=|["']\s*(?::|=>)\s*["'])([A-Za-z0-9._~+/%=-]{7,}[A-Za-z0-9_~+/%=-])"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 30,
        meta: RuleMeta::new(
            ValidatorStrength::None,
            "ark",
            &[
                "cookie",
                "jsessionid",
                "phpsessid",
                "asp.net_sessionid",
                "connect.sid",
                "laravel_session",
                "__host-",
                "__secure-",
            ],
        )
        .with_subtype(SecretSubtype::SessionToken)
        .with_value_gate(http_auth::is_session_id),
    },
    DlpPattern {
        name: "dlp_csrf_token",
        // T09: key shapes as for the assignments; after a quoted key, a
        // subscript or a type the separator is required.
        pattern: concat!(
            csrf_key!(),
            "(?:",
            xml_value_attribute!(),
            "|",
            key_suffix!(),
            r#"(?::|=>|=)|)\s*(?:\\?["'])?("#,
            csrf_value!(),
            ")",
            // T20: `Wie lautet der Wert für „CSRF-Token“?` and the value in
            // the reply.
            r"|(?:csrf|xsrf)[ _-]?token",
            prose_handover!(),
            r"([A-Za-z0-9._~+/%=-]{8,})[ \t]*\r?(?m:$)",
        ),
        entity_group: "SECRET_TOKEN",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 25,
        meta: RuleMeta::new(ValidatorStrength::None, "ark", &["csrf", "xsrf"])
            .with_subtype(SecretSubtype::SessionToken)
            .with_value_gate(likeness::is_token_value)
            .with_key_gate(likeness::is_key_prefix),
    },
];

/// Runs after `hashes::RULES`, see the registry order in `rules/mod.rs`.
pub(super) const URL_USERINFO_RULES: &[DlpPattern] = &[
    DlpPattern {
        name: "dlp_url_userinfo_password",
        // G01: the username may be empty (`redis://:<password>@host:6379`).
        pattern: r#"(?i)\b(?:jdbc:)?[a-z][a-z0-9+.-]{1,20}://[^/\s:@]*:([^@\s/]{4,150})@[^\s/]+"#,
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(ValidatorStrength::None, "ark", &["://"])
            .with_subtype(SecretSubtype::Password)
            .with_value_gate(likeness::is_userinfo_password),
    },
    // T10: the token is the username, the password a constant
    // (`https://<token>:x-oauth-basic@github.com/…`).
    DlpPattern {
        name: "dlp_url_userinfo_token",
        pattern: r"(?i)\b[a-z][a-z0-9+.-]{1,20}://([^/\s:@]{8,150}):x-oauth-basic@[^\s/]+",
        entity_group: "SECRET_TOKEN",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::None,
            "https://github.blog/2012-09-21-easier-builds-and-deployments-using-git-over-https-and-oauth/",
            &["x-oauth-basic"],
        )
        .with_subtype(SecretSubtype::AccessToken)
        .with_value_gate(likeness::is_userinfo_token),
    },
];

/// G01: passwords of connection strings and LDAP binds. Runs after the URL
/// userinfo rules, see the registry order in `rules/mod.rs`.
pub(super) const CONNECTION_RULES: &[DlpPattern] = &[
    DlpPattern {
        name: "dlp_connection_string_password",
        // A `password`/`pwd` key of a URL query (also `&amp;`/`&#38;` in XML) or of a
        // key/value string, the value quoted, in ODBC braces or bare: a bare
        // value runs to `;`, a quote or backtick, the line end or the next libpq
        // `key=` and may hold spaces (ADO.NET); after a `;` the bare value
        // runs to the next `;` and may hold ` key=`. Oracle thin/OCI URLs
        // carry it as `user/<password>@`. `connection::is_connection_string`
        // checks that the key belongs to a connection string.
        pattern: concat!(
            r"(?i)(?:",
            query_separator!(),
            r#"(?:password|pwd)=([^&#\s"'<>]{1,150})"#,
            r#"|;[ \t]*(?:password|pwd)[ \t]*=[ \t]*"#,
            r#"([^;"'`\s{][^;"'`\r\n]{0,149}?)[ \t]*(?:;|\\?["'`]|\r|(?m:$))"#,
            r#"|(?:(?m:^)|[;\s"'{(])(?:password|pwd)[ \t]*=[ \t]*"#,
            r#"(?:"([^"\r\n]{1,150})"|'([^'\r\n]{1,150})'|\{([^{}\r\n]{1,150})\}"#,
            r#"|([^;"'`\s{][^;"'`\r\n]{0,149}?)(?:[ \t]*(?:;|\\?["'`]|\r|(?m:$))|[ \t]+[A-Za-z_]+[ \t]*=))"#,
            r#"|jdbc:oracle:(?:thin|oci8?):[^/\s:@"']{1,64}/([^@\s"']{1,150})@)"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::Structure,
            "https://learn.microsoft.com/en-us/dotnet/framework/data/adonet/connection-string-syntax",
            &["password", "pwd", "jdbc:oracle"],
        )
        .with_subtype(SecretSubtype::ConnectionString)
        .with_context_gate(connection::is_connection_string)
        .with_value_gate(likeness::is_connection_password),
    },
    DlpPattern {
        name: "dlp_ldap_bind_password",
        // The bind password of the OpenLDAP client tools (`ldapsearch … -w
        // <password>`), of `bindpw`/`bind_pw`/`bindCredential` keys in any
        // naming convention
        // (nss-pam-ldapd, pam_ldap, Keycloak), `ldap_default_authtok` (SSSD)
        // and the Apache `AuthLDAPBindPassword` directive; a directive
        // without `=`/`:` only at the start of its line. A bare value ends
        // before an escape, a tag and a trailing `,`.
        pattern: concat!(
            r"(?i)(?:(?-u:\b)ldap(?:search|modify|add|delete|passwd|whoami|compare|modrdn|exop)(?-u:\b)",
            r"[^\r\n|;&]{0,300}?[ \t](?-i:-w)[ \t]*",
            r#"|(?:(?-u:\b)|_)(?:bind[_-]?pw|bind[_-]?credentials?|ldap_default_authtok)(?-u:\b)["']?[ \t]*[=:][ \t]*"#,
            r"|(?m:^)[ \t]{0,16}(?:bindpw|ldap_default_authtok|AuthLDAPBindPassword)[ \t]+)",
            r#"(?:"([^"\r\n]{1,150})"|'([^'\r\n]{1,150})'|([^\s"'`|;&<>\\]{0,149}[^\s"'`|;&<>\\,]))"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::Format,
            "https://www.openldap.org/software/man.cgi?query=ldapsearch",
            &[
                "ldap",
                "bindpw",
                "bind_pw",
                "bind-pw",
                "bindcredential",
                "bind_credential",
                "bind-credential",
            ],
        )
        .with_subtype(SecretSubtype::Password)
        .with_value_gate(likeness::is_connection_password),
    },
    DlpPattern {
        name: "dlp_cli_password",
        // G03: a password on a command line. After the tool name the option
        // may follow within the line (also across `\`-continued lines, not
        // past `|`, `;` or `&`): `curl -u/--user user:<password>`, the
        // MySQL/MariaDB clients `-p<password>` (attached; `-p db` prompts)
        // and `--password=`, a shell `PGPASSWORD=`, `sshpass -p`,
        // `docker`/`podman login -p/--password` (not `--password-stdin`),
        // `htpasswd` in batch mode (`-b`: the last of file, user and
        // password, without the file under `-n`), PowerShell
        // `ConvertTo-SecureString` with a literal and `-AsPlainText`, and
        // `net use \\server\share` with a password before or after `/user:`
        // (`*` prompts). Repetitions stay bounded and the piped literal
        // ASCII, so every match starts at most 64 bytes before a keyword
        // and the rule is searched near its keyword hits only.
        pattern: concat!(
            r"(?i)(?:(?:(?-u:\b)curl(?-u:\b)(?:[^\r\n|;&]|\\\r?\n){0,256}?[ \t]",
            r#"(?:(?-i:-u)[ \t]*|--user(?:[ \t]+|=))["']?[^\s"':]{0,64}:"#,
            r"|(?-u:\b)(?:mysql(?:dump|admin|import|show|check|pump|binlog)?",
            r"|mariadb(?:-dump|-admin|-import|-show|-check)?)(?:\.exe)?(?-u:\b)",
            r"(?:[^\r\n|;&]|\\\r?\n){0,256}?[ \t](?:(?-i:-p)|--password=)",
            r"|(?:(?m:^)|[ \t;&|(])(?:(?:export|env)[ \t]{1,4})?pgpassword=",
            r"|(?-u:\b)sshpass(?-u:\b)(?:[^\r\n|;&]|\\\r?\n){0,256}?[ \t](?-i:-p)[ \t]*",
            r"|(?-u:\b)(?:docker|podman|nerdctl|buildah|skopeo)(?:\.exe)?[ \t]+login(?-u:\b)",
            r"(?:[^\r\n|;&]|\\\r?\n){0,256}?[ \t](?:(?-i:-p)[ \t]*|--password(?:[ \t]+|=))",
            r"|(?-u:\b)htpasswd(?:\.exe)?(?:[ \t]+(?-i:-[A-Zac-mo-z0-9]+)(?:[ \t]+[0-9]{1,3})?)*",
            r"[ \t]+(?-i:-(?:[A-Za-z]*n[A-Za-z]*b|[A-Za-z]*b[A-Za-z]*n)[A-Za-z]*)",
            r"(?:[ \t]+(?-i:-[A-Zac-mo-z0-9]+)(?:[ \t]+[0-9]{1,3})?)*",
            r#"[ \t]+[^\s<>"'-][^\s<>]{0,63}[ \t]+"#,
            r"|(?-u:\b)htpasswd(?:\.exe)?(?:[ \t]+(?-i:-[A-Zac-mo-z0-9]+)(?:[ \t]+[0-9]{1,3})?)*",
            r"[ \t]+(?-i:-[A-Zac-mo-z]*b[A-Zac-mo-z]*)",
            r"(?:[ \t]+(?-i:-[A-Zac-mo-z0-9]+)(?:[ \t]+[0-9]{1,3})?)*",
            r#"[ \t]+[^\s<>"'-][^\s<>]{0,255}[ \t]+[^\s<>"'-][^\s<>]{0,63}[ \t]+"#,
            r"|(?-u:\b)convertto-securestring[ \t]+(?:-asplaintext(?:[ \t]+-force)?",
            r"|-force[ \t]+-asplaintext)[ \t]+(?:-string[ \t]+)?",
            r#")(?:"([^"\r\n]{1,150})"|'([^'\r\n]{1,150})'|([^\s"'`|;&<>\\]{0,149}[^\s"'`|;&<>\\,]))"#,
            r#"|(?-u:\b)convertto-securestring[ \t]+(?:-string[ \t]+)?"#,
            r#"(?:\\?"([^"$\\\r\n]{1,150})\\?"|'([^'\r\n]{1,150})')[ \t]+(?:-force[ \t]+)?-asplaintext"#,
            r#"|(?:"((?-u:[ !#%-~]){1,48})"|'((?-u:[ -&(-~]){1,48})')[ \t]?\|[ \t]?"#,
            r"convertto-securestring[ \t]+(?:-force[ \t]+)?-asplaintext",
            r#"|(?-u:\b)net use[ \t]+(?:[a-z]:[ \t]+)?(?:"\\\\[^"\r\n]{1,200}"|\\\\[^\s"]{1,200})[ \t]+"#,
            r#"(?:"([^"\r\n]{1,150})"|([^\s"/*][^\s"]{0,149}))[ \t]+(?:/[a-z]{1,16}(?::\S{0,64})?[ \t]+){0,8}?/u(?:ser)?:"#,
            r#"|(?-u:\b)net use[ \t]+(?:[a-z]:[ \t]+)?(?:"\\\\[^"\r\n]{1,200}"|\\\\[^\s"]{1,200})[ \t]+"#,
            r#"(?:/[a-z]{1,16}(?::\S{0,64})?[ \t]+){0,8}?/u(?:ser)?:\S{1,128}[ \t]+(?:"([^"\r\n]{1,150})"|([^\s"/*][^\s"]{0,149})))"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::Format,
            "https://curl.se/docs/manpage.html#-u",
            &[
                "curl",
                "mysql",
                "mariadb",
                "pgpassword",
                "sshpass",
                "docker",
                "podman",
                "nerdctl",
                "buildah",
                "skopeo",
                "htpasswd",
                "convertto-securestring",
                "net use",
            ],
        )
        .with_subtype(SecretSubtype::Password)
        .with_value_gate(likeness::is_cli_password),
    },
    DlpPattern {
        name: "dlp_netrc_password",
        // G04: the password of a `.netrc`/`_netrc` entry. The tokens are
        // whitespace-separated, also one per line: `machine <host>` (a
        // dotted host name, an address or `localhost`; `machine learning`
        // is prose) or `default login <user>` at the start of a line, up to
        // three `login`/`account`/`port` pairs, then `password <value>`
        // (curl also reads a quoted value).
        pattern: concat!(
            r"(?:(?-u:\b)machine[ \t\r\n]{1,16}",
            r"(?:[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63}){1,8}|localhost|\[[0-9A-Fa-f:.]{2,45}\])",
            r"(?::[0-9]{1,5})?",
            r"|(?m:^)[ \t]{0,16}default[ \t\r\n]{1,16}login[ \t\r\n]{1,16}[^\s]{1,128})",
            r"(?:[ \t\r\n]{1,16}(?:login|account|port)[ \t\r\n]{1,16}[^\s]{1,128}){0,3}",
            r#"[ \t\r\n]{1,16}password[ \t\r\n]{1,16}(?:"([^"\r\n]{1,150})"|([^\s"]{1,150}))"#,
        ),
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::Format,
            "https://www.gnu.org/software/inetutils/manual/html_node/The-_002enetrc-file.html",
            &["machine", "default"],
        )
        .with_subtype(SecretSubtype::Password)
        .with_value_gate(likeness::is_cli_password),
    },
    DlpPattern {
        name: "dlp_docker_config_auth",
        // G04: the `auth` value of a registry entry in a Docker/Podman
        // `config.json`/`auth.json` (also inside a `.dockerconfigjson`
        // secret, there also as an escaped JSON string): base64 of
        // `user:password`, checked like a Basic credential
        // (`http_auth::is_basic_credentials`).
        pattern: r#""auth\\?"[ \t]{0,16}:[ \t]{0,16}\\?"([A-Za-z0-9+/]{8,1024}={0,2})\\?""#,
        entity_group: "CREDENTIAL",
        validator: Some(is_secret_value),
        span_group: Some(1),
        base_score: 35,
        meta: RuleMeta::new(
            ValidatorStrength::Structure,
            "https://docs.docker.com/reference/cli/docker/login/#credential-stores",
            &["\"auth"],
        )
        .with_subtype(SecretSubtype::Password)
        .with_value_gate(http_auth::is_basic_credentials),
    },
];

/// Shared value check of the credential and hash rules.
pub(super) fn is_secret_value(candidate: &str) -> bool {
    let value = candidate
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    let references_secret_storage = value.contains("getenv(")
        || value.contains("environ.")
        || value.starts_with("process.env.")
        || value.contains("env::var(")
        || value.contains("secret_key_ref");
    let has_multiple_characters = value
        .chars()
        .next()
        .is_some_and(|first| value.chars().any(|character| character != first));
    value.len() >= 4
        && has_multiple_characters
        && !references_secret_storage
        && !matches!(
            value.as_str(),
            "redacted"
                | "[redacted]"
                | "%5bredacted%5d"
                | "changeme"
                | "your-token-here"
                | "replace-me"
                | "your_api_key_here"
        )
        && !value.starts_with("${")
        && !value.starts_with('<')
        && !value.starts_with('[')
}

/// Marker words of documented example and test values, lower case. Long
/// markers are rare in random base62 (about 62^-6 per position); they count at
/// the start or end of a word (`EXAMPLEKEY`, `CYEXAMPLE`, `Musterpasswort`),
/// not inside one (`resampler`).
const LONG_EXAMPLE_MARKERS: &[&str] = &["example", "sample", "beispiel", "muster"];

/// Short markers turn up by chance in random tokens (`…7Test…`); they count
/// only as a whole word or when repeated.
const SHORT_EXAMPLE_MARKERS: &[&str] = &["test", "fake", "dummy"];

/// Marker words and compounds (F-GEN2) that a documented value may cut to
/// its field length (`Eexampl0123!`, `Ttestke1234!`): a word ending in at
/// least [`MIN_CUT_MARKER_LEN`] leading letters of one of them is a marker.
const CUT_MARKERS: &[&str] = &["examplekey", "testkey", "sample", "beispiel", "muster"];

/// Letters of a cut marker; shorter cuts (`exam`, `test`) are ordinary words.
const MIN_CUT_MARKER_LEN: usize = 6;

/// Values longer than this (alphanumeric characters, i.e. PEM bodies) need a
/// repeated short marker: one whole short word turns up by chance in long base64.
const WHOLE_MARKER_MAX_LEN: usize = 256;

/// Lines above a value that may hold its example context.
const EXAMPLE_CONTEXT_LINES_BEFORE: usize = 3;

/// Share of a value (in per mille of its alphanumeric characters) that repeated
/// chunks, sequential runs and same-character runs must cover.
const LOW_VARIETY_MIN_COVERAGE: usize = 600;

/// Example/test marker check shared by every secret rule (T06): `value` names
/// an example or test value if it holds `EXAMPLE`, `SAMPLE`, `BEISPIEL` or
/// `MUSTER` at the start or end of a word, `TEST`/`TESTKEY`, `FAKE` or `DUMMY`
/// as a whole word, or any marker at least twice. Words end at separators and
/// at case or letter/digit changes (`myTestKey`, `TEST_TOKEN`); a marker merely
/// embedded in a word (`aXtestQ`, `resampler`) does not count. The Stripe mode
/// segment (`sk_test_`) is format, not a marker.
pub fn has_example_marker(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if LONG_EXAMPLE_MARKERS
        .iter()
        .chain(SHORT_EXAMPLE_MARKERS)
        .any(|marker| lower.matches(marker).count() >= 2)
    {
        return true;
    }
    let whole_short_words =
        value.bytes().filter(u8::is_ascii_alphanumeric).count() <= WHOLE_MARKER_MAX_LEN;
    value_words(value).any(|(start, word)| {
        let word = word.to_ascii_lowercase();
        let stem = word.strip_suffix("key").unwrap_or(&word);
        LONG_EXAMPLE_MARKERS
            .iter()
            .any(|marker| stem.starts_with(marker) || stem.ends_with(marker))
            || ends_with_cut_marker(&word)
            || (whole_short_words
                && SHORT_EXAMPLE_MARKERS.contains(&stem)
                && !is_stripe_mode(value, start, &word))
    })
}

/// F-GEN2: `word` (lower case) ends in a marker cut to the field length,
/// see [`CUT_MARKERS`].
fn ends_with_cut_marker(word: &str) -> bool {
    CUT_MARKERS
        .iter()
        .any(|marker| (MIN_CUT_MARKER_LEN..=marker.len()).any(|len| word.ends_with(&marker[..len])))
}

/// Hex digits from which a generic value counts as machine-issued (F-GEN2):
/// 128-bit keys and longer.
const MACHINE_HEX_MIN_LEN: usize = 32;

/// Characters of a hex, digit or base62 run that, next to a short prefix or
/// suffix, make a generic value machine-issued (T18).
const MACHINE_RUN_MIN_LEN: usize = 24;

/// The machine-issued part of a generic value (F-GEN2, T18), to which the
/// fixed-format repetition check applies: a whole value of at least
/// [`MACHINE_HEX_MIN_LEN`] hex digits, the shape of generated API secrets and
/// digests, or a run of at least [`MACHINE_RUN_MIN_LEN`] characters next to a
/// shorter prefix or suffix, the shape of provider-issued keys (`SK…`,
/// `dapi…`, `…-us10`, `shippo_live_…`, dash-separated hex groups). The run is
/// the longest `-`/`_`-separated segment, without a letter prefix glued to a
/// hex run (`SK`, `dapi`). A value with other characters is chosen, not
/// issued. The backslash of an escaped closing quote (`…deadbeef\"` in a
/// notebook) does not count.
pub fn machine_issued_run(value: &str) -> Option<&str> {
    let value = value.trim_end_matches('\\');
    if value.len() >= MACHINE_HEX_MIN_LEN && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Some(value);
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return None;
    }
    let run = value
        .split(['-', '_'])
        .map(|segment| {
            let hex_start = segment
                .bytes()
                .rposition(|byte| !byte.is_ascii_hexdigit())
                .map_or(0, |index| index + 1);
            let hex_run = &segment[hex_start..];
            if hex_run.len() >= MACHINE_RUN_MIN_LEN
                && segment[..hex_start]
                    .bytes()
                    .all(|byte| byte.is_ascii_alphabetic())
            {
                hex_run
            } else {
                segment
            }
        })
        .max_by_key(|run| run.len())?;
    (run.len() >= MACHINE_RUN_MIN_LEN && run.len() < value.len() && 2 * run.len() > value.len())
        .then_some(run)
}

/// How a value lacks variety (T06), see [`low_variety`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LowVariety {
    /// Random enough.
    No,
    /// Covered only together with sequential runs (`AKIA1234567890ABCDEF`):
    /// a hand-typed demo value as often as a documented one, so it needs
    /// explicit example context even in a fixed provider format.
    Sequential,
    /// Covered by repeated chunks and same-character runs alone.
    Repeated,
}

/// Low-variety check (T06): repeated chunks (`abcabc…`, `deadbeefdeadbeef…`),
/// sequential runs (`1234567890abcdef`) and same-character runs (`000000…`)
/// cover at least 60 % of the value's alphanumeric characters.
#[cfg(test)]
pub fn is_low_variety(value: &str) -> bool {
    low_variety(value) != LowVariety::No
}

/// [`is_low_variety`] with the kind of coverage. Only a fixed-format provider
/// value ([`LowVariety::Repeated`]) or a value in explicit example context is
/// rejected for this; a generic password such as `abcabcabcabc` stays a secret.
pub fn low_variety(value: &str) -> LowVariety {
    let (repeated, with_sequential, length) = low_variety_coverage(value);
    let enough = |covered: usize| covered * 1000 >= length * LOW_VARIETY_MIN_COVERAGE;
    if length == 0 {
        LowVariety::No
    } else if enough(repeated) {
        LowVariety::Repeated
    } else if enough(with_sequential) {
        LowVariety::Sequential
    } else {
        LowVariety::No
    }
}

/// Whether any repeated chunk, sequential run or same-character run occurs in
/// `value`: a cheap precondition for a low-variety part of it.
pub fn has_low_variety_run(value: &str) -> bool {
    low_variety_coverage(value).1 > 0
}

/// Alphanumeric characters of `value` covered by repeated chunks and
/// same-character runs, covered when sequential runs are added, and the
/// number of alphanumeric characters (0 below 8).
fn low_variety_coverage(value: &str) -> (usize, usize, usize) {
    let mut characters = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'\\' {
            // Escaped line breaks (`\n`) of PEM bodies in JSON strings.
            bytes.next();
        } else if byte.is_ascii_alphanumeric() {
            characters.push(byte.to_ascii_lowercase());
        }
    }
    characters.truncate(8192);
    let length = characters.len();
    if length < 8 {
        return (0, 0, 0);
    }
    let mut covered = vec![false; length];
    for period in 1..=64.min(length - 1) {
        // Same-character runs need 8 characters, repeated chunks 6 repeated ones.
        let min_repeated = if period == 1 { 7 } else { 6 };
        let mut index = 0;
        while index + period < length {
            let mut end = index;
            while end + period < length && characters[end] == characters[end + period] {
                end += 1;
            }
            if end - index >= min_repeated {
                covered[index..end + period].fill(true);
            }
            index = end + 1;
        }
    }
    let count = |covered: &[bool]| covered.iter().filter(|covered| **covered).count();
    let repeated = count(&covered);
    let mut start = 0;
    for index in 1..=length {
        let ascending = index < length && {
            let (previous, next) = (characters[index - 1], characters[index]);
            next == previous + 1 || matches!((previous, next), (b'9', b'0' | b'a'))
        };
        if !ascending {
            if index - start >= 6 {
                covered[start..index].fill(true);
            }
            start = index;
        }
    }
    (repeated, count(&covered), length)
}

/// Explicit example/test context (T06): the line of the value or one of the
/// three lines before it (a comment above a config block) calls the value an example, sample, dummy, fake, fixture, mock,
/// placeholder or documentation value (DE: Beispiel…, Muster…, Testdaten,
/// Testwert…, Platzhalter, Dokumentation). Host names such as `example.com`
/// and paths do not count.
pub fn has_example_context(text: &str, start: usize, end: usize) -> bool {
    let mut window_start = start;
    for _ in 0..=EXAMPLE_CONTEXT_LINES_BEFORE {
        window_start = text[..window_start].rfind('\n').unwrap_or(0);
    }
    let window_end = text[end..]
        .find('\n')
        .map_or(text.len(), |index| end + index);
    let window_start = floor_char_boundary(text, window_start.max(start.saturating_sub(512)));
    let window_end = floor_char_boundary(text, window_end.min(end + 256));
    text[window_start..window_end]
        .split(|character: char| {
            !(character.is_alphanumeric() || matches!(character, '.' | '/' | '@'))
        })
        .map(|word| word.trim_end_matches('.').to_lowercase())
        .any(|word| {
            matches!(
                word.as_str(),
                "example"
                    | "examples"
                    | "sample"
                    | "samples"
                    | "dummy"
                    | "fake"
                    | "fixture"
                    | "fixtures"
                    | "mock"
                    | "placeholder"
                    | "docs"
                    | "documentation"
                    | "dokumentation"
                    | "testdaten"
            ) || ["beispiel", "muster", "testwert", "platzhalter"]
                .iter()
                .any(|prefix| word.starts_with(prefix))
        })
}

/// T06 decision for one match: a marker word rejects every secret rule;
/// repeated-chunk values reject fixed-format rules always, sequential-run values
/// and generic credential rules only in explicit example context.
pub fn is_example_value(
    value: &str,
    fixed_format: bool,
    example_context: impl FnOnce() -> bool,
) -> bool {
    has_example_marker(value)
        || match low_variety(value) {
            LowVariety::No => false,
            LowVariety::Repeated if fixed_format => true,
            LowVariety::Repeated | LowVariety::Sequential => example_context(),
        }
}

/// Prefixes of provider tokens whose body is base64 (T22): PyPI macaroons,
/// Grafana Cloud and 1Password service account tokens.
const BASE64_TOKEN_PREFIXES: &[&str] = &["pypi-", "glc_", "ops_"];

/// Base64 characters (12 bytes) from which a value is decoded for the
/// example check (T22); shorter values carry no hidden marker run.
const DECODED_MIN_LEN: usize = 16;

/// Base64 characters up to which a value is decoded (T22).
const DECODED_MAX_LEN: usize = 16 * 1024;

/// Alphanumeric characters of a decoded printable run that the repetition
/// check needs (T22): a 16-character fill, not a short word.
const DECODED_REPEATED_MIN_LEN: usize = 16;

/// T22: whether `value`, canonical standard or URL-safe base64, optionally
/// after a known token prefix ([`BASE64_TOKEN_PREFIXES`]), decodes to an
/// example or test payload ([`is_example_payload`]). A Kubernetes Secret
/// `data:` value, a Grafana key or an `ops_` token shows its fill only after
/// decoding.
pub fn is_decoded_example(value: &str) -> bool {
    let body = BASE64_TOKEN_PREFIXES
        .iter()
        .find_map(|prefix| value.strip_prefix(prefix))
        .unwrap_or(value);
    (DECODED_MIN_LEN..=DECODED_MAX_LEN).contains(&body.len())
        && [
            Base64Kind::Standard,
            Base64Kind::StandardUnpadded,
            Base64Kind::UrlSafe,
        ]
        .into_iter()
        .find_map(|kind| base64_decode(body, kind))
        .is_some_and(|decoded| is_example_payload(&decoded))
}

/// T22: whether decoded bytes carry an example or test value: a printable
/// ASCII run (split at control and non-ASCII bytes and at JSON quotes) holds a
/// marker word ([`has_example_marker`]; a dotted host name such as the
/// TestPyPI location `test.pypi.org` is none) or is covered by repeated chunks
/// ([`LowVariety::Repeated`]) over at least [`DECODED_REPEATED_MIN_LEN`]
/// alphanumeric characters. Random bytes and random printable secrets have
/// neither.
pub fn is_example_payload(decoded: &[u8]) -> bool {
    printable_runs(decoded)
        .any(|run| (!is_host_name(run) && has_example_marker(run)) || is_repeated_fill(run))
}

/// H01: whether decoded key octets carry a fill of repeated chunks
/// (`EXAMPLEKEYEXAMPLEKEY…`, `TESTKEYTESTKEY…`) instead of key material.
/// Marker words alone do not count here: a real key's free text
/// (`ci@test-runner`, `<dev@example.com>`) may hold one, and the caller drops
/// only the OpenSSH comment and PGP User IDs
/// (`structure::private_key_material`), not every text field.
pub fn has_repeated_fill(decoded: &[u8]) -> bool {
    printable_runs(decoded).any(is_repeated_fill)
}

/// Printable ASCII runs of at least four bytes in decoded bytes, split at
/// control and non-ASCII bytes and at JSON quotes (T22).
fn printable_runs(decoded: &[u8]) -> impl Iterator<Item = &str> {
    decoded
        .split(|byte| !(b' '..=b'~').contains(byte) || *byte == b'"')
        .filter(|run| run.len() >= 4)
        .filter_map(|run| std::str::from_utf8(run).ok())
}

/// A printable run covered by repeated chunks ([`LowVariety::Repeated`]) over
/// at least [`DECODED_REPEATED_MIN_LEN`] alphanumeric characters (T22).
fn is_repeated_fill(run: &str) -> bool {
    run.bytes().filter(u8::is_ascii_alphanumeric).count() >= DECODED_REPEATED_MIN_LEN
        && low_variety(run) == LowVariety::Repeated
}

/// A dotted host name (`test.pypi.org`, `my.1password.com`).
fn is_host_name(run: &str) -> bool {
    run.contains('.')
        && run
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

/// Alphanumeric words of `value` with their byte offsets, split at every other
/// character, at lower→upper and letter↔digit changes and before the last
/// capital of an upper-case run that continues in lower case (`AKIATest`).
fn value_words(value: &str) -> impl Iterator<Item = (usize, &str)> {
    #[derive(PartialEq)]
    enum Class {
        Upper,
        Lower,
        Digit,
    }
    fn class(byte: u8) -> Option<Class> {
        match byte {
            b'A'..=b'Z' => Some(Class::Upper),
            b'a'..=b'z' => Some(Class::Lower),
            b'0'..=b'9' => Some(Class::Digit),
            _ => None,
        }
    }
    let bytes = value.as_bytes();
    let mut boundaries = Vec::new();
    let mut word_start = None;
    for (index, &byte) in bytes.iter().enumerate() {
        let Some(current) = class(byte) else {
            if let Some(start) = word_start.take() {
                boundaries.push((start, index));
            }
            continue;
        };
        let Some(start) = word_start else {
            word_start = Some(index);
            continue;
        };
        let previous = class(bytes[index - 1]).expect("inside a word");
        if previous == current {
            continue;
        }
        if previous == Class::Upper && current == Class::Lower {
            if index - start >= 2 {
                boundaries.push((start, index - 1));
                word_start = Some(index - 1);
            }
            continue;
        }
        boundaries.push((start, index));
        word_start = Some(index);
    }
    if let Some(start) = word_start {
        boundaries.push((start, bytes.len()));
    }
    boundaries
        .into_iter()
        .map(move |(start, end)| (start, &value[start..end]))
}

/// `test` in a Stripe key prefix (`sk_test_`, `rk_test_`, `pk_test_`).
fn is_stripe_mode(value: &str, start: usize, word: &str) -> bool {
    word == "test"
        && start >= 3
        && matches!(
            &value.as_bytes()[start - 3..start],
            b"sk_" | b"rk_" | b"pk_" | b"sk-" | b"rk-"
        )
        && matches!(value.as_bytes().get(start + 4), Some(b'_' | b'-'))
        && value.as_bytes()[..start - 3]
            .last()
            .is_none_or(|byte| !byte.is_ascii_alphanumeric())
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

#[cfg(test)]
mod tests {
    use super::{
        has_example_context, has_example_marker, has_repeated_fill, is_decoded_example,
        is_example_payload, is_example_value, is_low_variety, low_variety, machine_issued_run,
        LowVariety,
    };

    /// Deterministic pseudo-random base62 strings (SplitMix64).
    fn random_base62(seed: u64, length: usize) -> String {
        const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let mut state = seed;
        (0..length)
            .map(|_| {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut mixed = state;
                mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                mixed ^= mixed >> 31;
                BASE62[(mixed % 62) as usize] as char
            })
            .collect()
    }

    #[test]
    fn marker_words_count_as_whole_words_or_long_markers() {
        for value in [
            concat!("AKIA", "IOSFODNN7", "EXAMPLE"),
            concat!("wJalrXUtnFEMI/", "K7MDENG/bPxRfiCY", "EXAMPLEKEY"),
            concat!("sk-ant-api03-", "EXAMPLEKEY", "EXAMPLEKEY"),
            concat!("ghp_", "TESTKEYTESTKEY", "TESTKEYTESTKEY", "000000"),
            concat!("hf_", "testtesttest", "testtest"),
            concat!("xoxb-", "1234-TEST-token"),
            "my_test_token_value",
            "myTestKeyValue42",
            concat!("sk_live_", "DummyValue12345678"),
            "FAKE_SECRET_9f3a1c7e",
            "Musterpasswort2026",
            "beispiel-schluessel-42",
            "sample_api_key_9f3a",
        ] {
            assert!(has_example_marker(value), "{value}");
        }
    }

    #[test]
    fn embedded_short_markers_and_stripe_modes_are_no_markers() {
        for value in [
            "aXtestQ9vLm2Rk7Wp4Zd",
            "q7FAKEm2Rk7Wp4Zd8Ln3",
            "Attestation2026!",
            "Contest-Winner-77",
            concat!("sk_test_", "Zq8Wm4Rk2Tn7", "Vb6Xc9Lp3Hd5Jf1"),
            concat!("rk_test_", "9f3a1c7e4b20", "d86f5ea9c317"),
            "Kx7!pQ2#vL9@rT4$",
            "resampler2026!",
            "Gegenbeispielhaft#77",
            "Ummusterung-Kx7q",
            "Xyzexamples9",
        ] {
            assert!(!has_example_marker(value), "{value}");
        }
    }

    #[test]
    fn long_hex_values_take_the_fixed_format_check() {
        let hex = "deadbeef".repeat(5);
        for value in [hex.as_str(), &"1234567890".repeat(4)] {
            assert_eq!(machine_issued_run(value), Some(value));
        }
        assert_eq!(machine_issued_run(&format!("{hex}\\")), Some(hex.as_str()));
        assert_eq!(machine_issued_run(&hex[..16]), None);
        assert_eq!(machine_issued_run("abcabcabcabc"), None);
        assert_eq!(
            machine_issued_run("Kx7pQ2vL1234567890abcdefRt4Mw8Zn3"),
            None
        );
    }

    #[test]
    fn runs_next_to_a_short_prefix_or_suffix_are_machine_issued() {
        let hex = "deadbeef".repeat(4);
        let digits = "1234567890".repeat(4);
        for (value, run) in [
            (format!("SK{hex}"), hex.as_str()),
            (format!("dapi{}", &digits[..32]), &digits[..32]),
            (format!("{hex}-us10"), hex.as_str()),
            (format!("{hex}-deadbeef-deadbeef"), hex.as_str()),
            (format!("shippo_live_{digits}"), digits.as_str()),
            (
                format!("sgp_local_{hex}deadbeef"),
                &format!("{hex}deadbeef"),
            ),
            (
                format!("xapp-1-A0B1C2D3E4F-1123456789012-{digits}{digits}"),
                &format!("{digits}{digits}"),
            ),
            (
                format!("svc_{}", "Kx7pQ2vLRt4Mw8Zn3aB9cD0e"),
                "Kx7pQ2vLRt4Mw8Zn3aB9cD0e",
            ),
        ] {
            assert_eq!(machine_issued_run(&value), Some(run), "{value}");
        }
        for value in [
            // No prefix or suffix, a run under 24 characters, a run shorter
            // than the rest, or characters of a chosen password.
            "Zq7Zq7Zq7Zq7Zq7Zq7Zq7Zq7",
            "abcd1234abcd1234abcd1234",
            "svc_abcabcabcabcabcabc",
            "Sommerurlaub-am-Meer-2026-abcabcabcabcabcabcabcabc",
            "Passwort123!",
            "deadbeefdeadbeefdeadbeefdeadbeef!",
            "x.deadbeefdeadbeefdeadbeefdeadbeef",
        ] {
            assert_eq!(machine_issued_run(value), None, "{value}");
        }
    }

    #[test]
    fn marker_words_cut_to_the_field_length_are_markers() {
        for value in ["Eexampl0123!", "Ttestke1234!", "Xbeispie42", "qzexamplek7"] {
            assert!(has_example_marker(value), "{value}");
        }
        for value in ["Testkeller2026!", "Exam2026!", "Kontext2026!", "Sampl3r!"] {
            assert!(!has_example_marker(value), "{value}");
        }
    }

    #[test]
    fn long_markers_count_at_word_edges() {
        for value in [
            "Musterpasswort2026",
            "counterexample-2026",
            "Examples4All",
            "resampler-resampler",
        ] {
            assert!(has_example_marker(value), "{value}");
        }
    }

    #[test]
    fn single_sequential_runs_need_example_context() {
        for value in [
            concat!("AKIA", "1234567890", "ABCDEF"),
            concat!("ghp_", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "123456"),
            concat!("abcdefghijklmnopqrstuvwxyz", "1234567890", "ABCD"),
        ] {
            assert_eq!(low_variety(value), LowVariety::Sequential, "{value}");
            assert!(!is_example_value(value, true, || false), "{value}");
            assert!(is_example_value(value, true, || true), "{value}");
        }
        for value in [
            concat!("AKIA", "1234567890", "123456"),
            concat!("ghp_", "ABCDEFGH", "ABCDEFGH", "ABCDEFGH", "ABCDEFGH", "ABCD"),
        ] {
            assert_eq!(low_variety(value), LowVariety::Repeated, "{value}");
            assert!(is_example_value(value, true, || false), "{value}");
        }
    }

    #[test]
    fn markers_in_random_base62_do_not_trigger_by_chance() {
        let hits = (0..20_000)
            .filter(|seed| has_example_marker(&random_base62(*seed, 48)))
            .count();
        // A whole short word appears with a chance of about 1e-5 per value.
        assert!(hits <= 2, "{hits} random values carried a marker");
        let long = random_base62(7, 4096);
        assert!(!has_example_marker(&long));
    }

    #[test]
    fn low_variety_covers_repeats_runs_and_fills() {
        for value in [
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "1234567890123456789012345678901234567890",
            concat!(
                "0x",
                "1234567890abcdef",
                "1234567890abcdef",
                "1234567890abcdef",
                "1234567890abcdef"
            ),
            "abcabcabcabc",
            "00000000000000000000",
            concat!("AIza", "aaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaa"),
            concat!(
                "sk-",
                "aB12aB12aB12aB12aB12aB12",
                "aB12aB12aB12aB12aB12aB12"
            ),
            concat!("ASIA", "EXAMPLEKEY", "EXAMPL"),
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----",
                "\\nTUlJQkVYQU1QTEVLRVlFWEFNUExFS0VZRVhBTVBMRUtFWUVYQU1QTEVLRVlFWEFNUExFS0VZ\\n"
            ),
        ] {
            assert!(is_low_variety(value), "{value}");
        }
    }

    #[test]
    fn random_values_and_short_repeats_are_not_low_variety() {
        for seed in 0..2_000 {
            let value = random_base62(seed, 40);
            assert!(!is_low_variety(&value), "{value}");
        }
        for value in [
            concat!("ghp_", "Zq7Zq7Zq7Zq7", "Wm4Rk8Tn2Vb6Xc9Lp3Hd5Jf1"),
            "Kx7pQ2vL1234567890abcdefRt4Mw8Zn3Bc6Hs9Jd",
            "s3cr3t",
            "Sommer2026!",
        ] {
            assert!(!is_low_variety(value), "{value}");
        }
    }

    #[test]
    fn example_context_is_explicit_and_ignores_host_names() {
        let text = "# Beispielwert aus der Doku\npassword=abcabcabcabc\n";
        let start = text.find("abc").unwrap();
        assert!(has_example_context(text, start, start + 12));
        let text = "Example config:\napi_key: 1234567890123456\n";
        let start = text.find("1234").unwrap();
        assert!(has_example_context(text, start, start + 16));
        let text = "# fixtures/auth.yaml\ntoken: deadbeefdeadbeef # dummy";
        let start = text.find("dead").unwrap();
        assert!(has_example_context(text, start, start + 16));

        for text in [
            "base_url: https://api.example.com/v2\npassword=abcabcabcabc",
            "see docs/setup.md\nsmtp: mail@example.org\npassword=abcabcabcabc",
            "# example\n\n\n\npassword=abcabcabcabc",
            "Example config:\nhost: db\nport: 5432\nuser: app\npassword=abcabcabcabc",
        ] {
            let start = text.find("abcabc").unwrap();
            assert!(!has_example_context(text, start, start + 12), "{text}");
        }
    }

    #[test]
    fn generic_values_need_context_for_low_variety_but_never_for_markers() {
        assert!(!is_example_value("abcabcabcabc", false, || false));
        assert!(is_example_value("abcabcabcabc", false, || true));
        assert!(is_example_value("abcabcabcabc", true, || false));
        assert!(!is_example_value(
            "Kx7pQ2vL1234567890abcdefRt4Mw8Zn3",
            false,
            || false
        ));
        assert!(is_example_value("example-password-1", false, || false));
        assert!(!is_example_value("Kx7!pQ2#vL9@rT4$", true, || true));
    }

    /// Canonical base64 of `bytes` (standard padded or URL-safe unpadded).
    fn base64(bytes: &[u8], url_safe: bool) -> String {
        let alphabet: &[u8] = if url_safe {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        } else {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        };
        let mut encoded = String::new();
        for chunk in bytes.chunks(3) {
            let word = chunk.iter().enumerate().fold(0u32, |word, (index, byte)| {
                word | u32::from(*byte) << (16 - 8 * index)
            });
            for index in 0..=chunk.len() {
                encoded.push(alphabet[(word >> (18 - 6 * index) & 63) as usize] as char);
            }
            if !url_safe {
                encoded.push_str(&"=".repeat(3 - chunk.len()));
            }
        }
        encoded
    }

    /// Deterministic pseudo-random bytes (SplitMix64 via [`random_base62`]).
    fn random_bytes(seed: u64, length: usize) -> Vec<u8> {
        random_base62(seed, 2 * length)
            .as_bytes()
            .chunks(2)
            .map(|pair| pair[0].wrapping_mul(31) ^ pair[1].wrapping_mul(7))
            .collect()
    }

    #[test]
    fn decoded_payloads_with_markers_or_repeated_chunks_are_examples() {
        for payload in [
            "EXAMPLEKEYEXAMPLEKEYEXAM",
            "TESTKEYTESTKEYTESTKEYTES",
            "deadbeefdeadbeefdeadbeef",
            "123456789012345678901234",
            "{\"k\":\"0123456789012345678901234567890\",\"n\":\"ci\",\"id\":1}",
            "abcdefghijklmnopqrst:TESTKEYTESTKEYTESTKEY",
        ] {
            assert!(is_example_payload(payload.as_bytes()), "{payload}");
            let encoded = base64(payload.as_bytes(), false);
            assert!(is_decoded_example(&encoded), "{encoded}");
            assert!(
                is_decoded_example(encoded.trim_end_matches('=')),
                "{encoded}"
            );
            assert!(is_decoded_example(&format!("glc_{encoded}")), "{encoded}");
        }
        // A macaroon: binary fields around the printable runs.
        let mut macaroon = b"\x02\x01\x08pypi.org\x02\x24".to_vec();
        macaroon.extend(b"\x00\x00\x06\x20EXAMPLEKEYEXAMPLEKEYEXAMPLEKEYEX");
        assert!(is_decoded_example(&format!(
            "pypi-{}",
            base64(&macaroon, true)
        )));
    }

    #[test]
    fn values_that_are_no_canonical_base64_are_not_decoded() {
        let encoded = base64(b"EXAMPLEKEYEXAMPLEKEYEXAM", false);
        for value in [
            // Too short, a broken alphabet, a padded body without padding
            // room, an unknown prefix.
            base64(b"TESTKEYTE", false),
            format!("{encoded}!"),
            format!("{encoded}="),
            format!("ab_{encoded}"),
        ] {
            assert!(!is_decoded_example(&value), "{value}");
        }
    }

    #[test]
    fn decoding_is_bounded_by_the_maximum_length() {
        // The L1 cost per match stays bounded: a value of DECODED_MAX_LEN
        // base64 characters is decoded, one block more is not.
        let payload = "EXAMPLEKEY".repeat(1300);
        let at_bound = base64(&payload.as_bytes()[..12 * 1024], false);
        assert_eq!(at_bound.len(), super::DECODED_MAX_LEN);
        assert!(is_decoded_example(&at_bound));
        assert!(!is_decoded_example(&base64(
            &payload.as_bytes()[..12 * 1024 + 3],
            false
        )));
    }

    #[test]
    fn host_names_in_decoded_payloads_are_no_markers() {
        let mut macaroon = b"\x02\x01\x0dtest.pypi.org\x02\x24".to_vec();
        macaroon.extend(b"\x00\x00\x06\x20");
        macaroon.extend(random_bytes(7, 32));
        assert!(!is_example_payload(&macaroon));
        assert!(!is_decoded_example(&format!(
            "pypi-{}",
            base64(&macaroon, true)
        )));
        assert!(is_example_payload(b"\x02\x01TESTKEY for ci.yaml\x00"));
    }

    #[test]
    fn random_base64_secrets_are_never_examples() {
        for seed in 0..5000 {
            for value in [
                base64(random_base62(seed, 24).as_bytes(), false),
                base64(
                    format!("{}:{}", random_base62(seed, 20), random_base62(!seed, 22)).as_bytes(),
                    false,
                ),
                base64(&random_bytes(seed, 32), false),
                format!("pypi-{}", base64(&random_bytes(seed, 96), true)),
                format!("glc_{}", base64(&random_bytes(seed, 48), false)),
            ] {
                assert!(!is_decoded_example(&value), "{seed}: {value}");
            }
        }
    }

    #[test]
    fn repeated_fill_of_key_octets_is_an_example_but_a_marker_comment_is_not() {
        // H01: the OpenSSH ed25519 layout with its 32- and 64-byte key halves.
        let key = |public: &[u8], private: &[u8], comment: &[u8]| {
            let mut raw = b"openssh-key-v1\0\0\0\0\x04none\0\0\0\x0bssh-ed25519\0\0\0 ".to_vec();
            raw.extend(public);
            raw.extend(b"\0\0\0@");
            raw.extend(private);
            raw.extend((comment.len() as u32).to_be_bytes());
            raw.extend(comment);
            raw
        };
        let fill =
            |word: &[u8], len: usize| word.iter().copied().cycle().take(len).collect::<Vec<_>>();
        assert!(has_repeated_fill(&key(
            &fill(b"EXAMPLEKEY", 32),
            &fill(b"EXAMPLEKEY", 64),
            b""
        )));
        assert!(has_repeated_fill(&key(
            &fill(b"TESTKEY", 32),
            &fill(b"TESTKEY", 64),
            b""
        )));
        for seed in 0..2000 {
            let real = key(
                &random_bytes(seed, 32),
                &random_bytes(!seed, 64),
                b"ci@test-runner",
            );
            assert!(!has_repeated_fill(&real), "{seed}");
            let pgp_uid = [random_bytes(seed, 96), b"Dev <dev@example.com>".to_vec()].concat();
            assert!(!has_repeated_fill(&pgp_uid), "{seed}");
        }
        // The T22 check on token payloads still counts a marker word.
        assert!(is_example_payload(b"\0\0ci@test-runner\0"));
    }
}
