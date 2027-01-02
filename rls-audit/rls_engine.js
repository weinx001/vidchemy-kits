/**
 * Vidchemy RLS Audit — browser-local static analysis engine.
 * Zero network calls, zero third-party dependencies. Works in browsers and Node.js.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.VidchemyRlsAudit = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const RULES = Object.freeze({
    RLS001: {
      severity: "CRITICAL",
      title: "Table created without Row Level Security",
      defaultFix:
        "Run ALTER TABLE ... ENABLE ROW LEVEL SECURITY, then add only owner or tenant-scoped policies.",
    },
    RLS002: {
      severity: "CRITICAL",
      title: "Overly broad Row Level Security policy",
      defaultFix:
        "Replace USING (true), WITH CHECK (true), or auth.role() = 'authenticated' with auth.uid() or verified tenant-membership checks.",
    },
    RLS003: {
      severity: "CRITICAL",
      title: "Privileged Supabase service key exposure",
      defaultFix:
        "Remove the service_role key from client code/config, rotate the key immediately, and keep it only in server-side secrets.",
    },
    RLS004: {
      severity: "HIGH",
      title: "User-editable metadata used for authorization",
      defaultFix:
        "Do not authorize with user_metadata or raw_user_meta_data. Use server-controlled app_metadata or an org_members RBAC table.",
    },
    RLS005: {
      severity: "HIGH",
      title: "SECURITY DEFINER function without search_path",
      defaultFix:
        "Add SET search_path = public, pg_temp to the function and schema-qualify every referenced object.",
    },
    RLS006: {
      severity: "MEDIUM",
      title: "Storage policy lacks owner isolation",
      defaultFix:
        "Scope storage.objects policies by bucket_id and an auth.uid()-derived folder or owner predicate.",
    },
  });

  const SEVERITY_WEIGHTS = Object.freeze({ CRITICAL: 10, HIGH: 5, MEDIUM: 2 });
  const SEVERITY_ORDER = Object.freeze({ CRITICAL: 0, HIGH: 1, MEDIUM: 2 });
  const PLACEHOLDER_VALUE = /(?:your[-_<]|replace|example|placeholder|change[-_]?me|demo[-_]?only|xxxx|<[^>]+>)/i;

  function buildLineStarts(text) {
    const starts = [0];
    for (let index = 0; index < text.length; index += 1) {
      if (text[index] === "\n") starts.push(index + 1);
    }
    return starts;
  }

  function lineNumberAt(lineStarts, offset) {
    let low = 0;
    let high = lineStarts.length - 1;
    while (low <= high) {
      const middle = Math.floor((low + high) / 2);
      if (lineStarts[middle] <= offset) {
        if (middle === lineStarts.length - 1 || lineStarts[middle + 1] > offset) return middle + 1;
        low = middle + 1;
      } else {
        high = middle - 1;
      }
    }
    return 1;
  }

  function maskSqlComments(sql) {
    const output = [];
    let quote = null;
    let dollarTag = null;

    for (let index = 0; index < sql.length; index += 1) {
      const char = sql[index];

      if (dollarTag) {
        if (sql.startsWith(dollarTag, index)) {
          output.push(dollarTag);
          index += dollarTag.length - 1;
          dollarTag = null;
        } else {
          output.push(char);
        }
        continue;
      }

      if (quote) {
        output.push(char);
        if (char === quote) {
          if (sql[index + 1] === quote) {
            output.push(sql[index + 1]);
            index += 1;
          } else {
            quote = null;
          }
        }
        continue;
      }

      if (char === "'" || char === '"') {
        quote = char;
        output.push(char);
        continue;
      }

      if (char === "$") {
        const match = sql.slice(index).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
        if (match) {
          dollarTag = match[0];
          output.push(dollarTag);
          index += dollarTag.length - 1;
          continue;
        }
      }

      if (char === "-" && sql[index + 1] === "-") {
        output.push(" ", " ");
        index += 1;
        while (index + 1 < sql.length && sql[index + 1] !== "\n") {
          output.push(" ");
          index += 1;
        }
        continue;
      }

      if (char === "/" && sql[index + 1] === "*") {
        output.push(" ", " ");
        index += 1;
        while (index + 1 < sql.length) {
          const next = sql[index + 1];
          if (next === "*" && sql[index + 2] === "/") {
            output.push(" ", " ");
            index += 2;
            break;
          }
          output.push(next === "\n" ? "\n" : " ");
          index += 1;
        }
        continue;
      }

      output.push(char);
    }

    return output.join("");
  }

  function maskCodeComments(code) {
    const output = [];
    let quote = null;

    for (let index = 0; index < code.length; index += 1) {
      const char = code[index];

      if (quote) {
        output.push(char);
        if (char === "\\") {
          if (index + 1 < code.length) {
            output.push(code[index + 1]);
            index += 1;
          }
        } else if (char === quote) {
          quote = null;
        }
        continue;
      }

      if (char === "'" || char === '"' || char === "`") {
        quote = char;
        output.push(char);
        continue;
      }

      if (char === "/" && code[index + 1] === "/") {
        output.push(" ", " ");
        index += 1;
        while (index + 1 < code.length && code[index + 1] !== "\n") {
          output.push(" ");
          index += 1;
        }
        continue;
      }

      if (char === "/" && code[index + 1] === "*") {
        output.push(" ", " ");
        index += 1;
        while (index + 1 < code.length) {
          const next = code[index + 1];
          if (next === "*" && code[index + 2] === "/") {
            output.push(" ", " ");
            index += 2;
            break;
          }
          output.push(next === "\n" ? "\n" : " ");
          index += 1;
        }
        continue;
      }

      output.push(char);
    }

    return output.join("");
  }

  function splitSqlStatements(sql, lineStarts) {
    const masked = maskSqlComments(sql);
    const statements = [];
    let quote = null;
    let dollarTag = null;
    let statementStart = 0;

    function pushStatement(endOffset) {
      let startOffset = statementStart;
      while (startOffset < endOffset && /\s/.test(masked[startOffset])) startOffset += 1;
      if (startOffset >= endOffset) return;
      const statementMasked = masked.slice(startOffset, endOffset);
      if (!statementMasked.trim()) return;
      statements.push({
        text: sql.slice(startOffset, endOffset),
        masked: statementMasked,
        startOffset,
        startLine: lineNumberAt(lineStarts, startOffset),
      });
    }

    for (let index = 0; index < masked.length; index += 1) {
      const char = masked[index];

      if (dollarTag) {
        if (masked.startsWith(dollarTag, index)) {
          index += dollarTag.length - 1;
          dollarTag = null;
        }
        continue;
      }

      if (quote) {
        if (char === quote) {
          if (masked[index + 1] === quote) {
            index += 1;
          } else {
            quote = null;
          }
        }
        continue;
      }

      if (char === "'" || char === '"') {
        quote = char;
        continue;
      }

      if (char === "$") {
        const match = masked.slice(index).match(/^\$[A-Za-z_][A-Za-z0-9_]*\$|^\$\$/);
        if (match) {
          dollarTag = match[0];
          index += dollarTag.length - 1;
          continue;
        }
      }

      if (char === ";") {
        pushStatement(index + 1);
        statementStart = index + 1;
      }
    }

    pushStatement(masked.length);
    return statements;
  }

  function normalizeTableName(rawName) {
    return rawName.replace(/["`]/g, "").replace(/\s+/g, "").toLowerCase();
  }

  function snippetAtLine(sourceLines, lineNumber) {
    const raw = sourceLines[lineNumber - 1] || "";
    const trimmed = raw.trim();
    return trimmed.length > 180 ? trimmed.slice(0, 177) + "..." : trimmed;
  }

  function countNewlines(text) {
    let count = 0;
    for (let index = 0; index < text.length; index += 1) {
      if (text[index] === "\n") count += 1;
    }
    return count;
  }

  function findFunctionSignature(maskedStatement) {
    const nameMatch = maskedStatement.match(/\bFUNCTION\s+([A-Za-z0-9_."]+)\s*\(/i);
    if (!nameMatch) return "";
    const name = nameMatch[1];
    const openParen = nameMatch.index + nameMatch[0].length - 1;
    let depth = 0;
    for (let index = openParen; index < maskedStatement.length; index += 1) {
      if (maskedStatement[index] === "(") depth += 1;
      if (maskedStatement[index] === ")") {
        depth -= 1;
        if (depth === 0) {
          const argumentsText = maskedStatement.slice(openParen + 1, index).replace(/\s+/g, " ").trim();
          return name + "(" + argumentsText + ")";
        }
      }
    }
    return name + "()";
  }

  function decodeJwtPayload(segment) {
    try {
      const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
      const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
      if (typeof Buffer !== "undefined" && typeof Buffer.from === "function") {
        return JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
      }
      if (typeof atob === "function") {
        const binary = atob(padded);
        const bytes = new Uint8Array(binary.length);
        for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
        return JSON.parse(new TextDecoder().decode(bytes));
      }
    } catch (_error) {
      return null;
    }
    return null;
  }

  function analyzeSqlStatements(source, sourceLines, statements, addFinding) {
    const enabledTables = new Set();

    for (const statement of statements) {
      const enabledMatch = statement.masked.match(
        /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z0-9_."]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i
      );
      if (enabledMatch) enabledTables.add(normalizeTableName(enabledMatch[1]));
    }

    for (const statement of statements) {
      const createTableMatch = statement.masked.match(
        /^\s*CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."]+)/i
      );
      if (createTableMatch) {
        const tableName = createTableMatch[1];
        if (!enabledTables.has(normalizeTableName(tableName))) {
          addFinding({
            ruleId: "RLS001",
            severity: RULES.RLS001.severity,
            title: RULES.RLS001.title,
            line: statement.startLine,
            snippet: snippetAtLine(sourceLines, statement.startLine),
            target: tableName,
            message: "Table " + tableName + " is created without ENABLE ROW LEVEL SECURITY.",
            fix:
              "Add ALTER TABLE " +
              tableName +
              " ENABLE ROW LEVEL SECURITY; and create explicit SELECT/INSERT/UPDATE/DELETE policies.",
          });
        }
      }

      const policyMatch = statement.masked.match(
        /^\s*CREATE\s+POLICY\s+("[^"]+"|[A-Za-z_][\w$-]*)\s+ON\s+([A-Za-z0-9_."]+)/i
      );
      if (policyMatch) {
        const policyName = policyMatch[1].replace(/^"|"$/g, "");
        const tableName = policyMatch[2];
        const broadPatterns = [
          { regex: /\bUSING\s*\(\s*true\s*\)/i, label: "USING (true)" },
          { regex: /\bWITH\s+CHECK\s*\(\s*true\s*\)/i, label: "WITH CHECK (true)" },
          {
            regex: /\bauth\.role\s*\(\s*\)\s*=\s*'authenticated'/i,
            label: "auth.role() = 'authenticated'",
          },
        ];
        let broadMatch = null;
        let broadLabel = "";
        for (const candidate of broadPatterns) {
          const match = statement.masked.match(candidate.regex);
          if (match && (!broadMatch || match.index < broadMatch.index)) {
            broadMatch = match;
            broadLabel = candidate.label;
          }
        }
        if (broadMatch) {
          const findingLine = statement.startLine + countNewlines(statement.masked.slice(0, broadMatch.index));
          addFinding({
            ruleId: "RLS002",
            severity: RULES.RLS002.severity,
            title: RULES.RLS002.title,
            line: findingLine,
            snippet: snippetAtLine(sourceLines, findingLine),
            target: tableName,
            policyName,
            message:
              "Policy " + policyName + " on " + tableName + " uses broad predicate " + broadLabel + ".",
            fix:
              "Replace " +
              broadLabel +
              " with auth.uid() = owner_id or a verified organization-membership predicate.",
          });
        }

        if (normalizeTableName(tableName) === "storage.objects") {
          const hasUidCheck = /\bauth\.uid\s*\(/i.test(statement.masked);
          const hasOwnerCheck =
            /\bowner(?:_id)?\s*=\s*(?:auth\.uid\s*\(|\(\s*select\s+auth\.uid\s*\()/i.test(statement.masked);
          if (!hasUidCheck && !hasOwnerCheck) {
            addFinding({
              ruleId: "RLS006",
              severity: RULES.RLS006.severity,
              title: RULES.RLS006.title,
              line: statement.startLine,
              snippet: snippetAtLine(sourceLines, statement.startLine),
              target: tableName,
              policyName,
              message:
                "Storage policy " + policyName + " on storage.objects has no auth.uid() or owner isolation.",
              fix:
                "Add (storage.foldername(name))[1] = auth.uid()::text (or an equivalent owner_id = auth.uid() check) plus bucket_id.",
            });
          }
        }
      }

      const isSecurityDefiner =
        /\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b/i.test(statement.masked) &&
        /\bSECURITY\s+DEFINER\b/i.test(statement.masked);
      if (isSecurityDefiner && !/\bSET\s+search_path\s*(?:=|TO)\s+/i.test(statement.masked)) {
        const signature = findFunctionSignature(statement.masked);
        addFinding({
          ruleId: "RLS005",
          severity: RULES.RLS005.severity,
          title: RULES.RLS005.title,
          line: statement.startLine,
          snippet: snippetAtLine(sourceLines, statement.startLine),
          target: signature,
          signature,
          message: "SECURITY DEFINER function " + (signature || "(unknown)") + " does not set search_path.",
          fix:
            "Add SET search_path = public, pg_temp to " +
            (signature || "the function") +
            " and schema-qualify every referenced object.",
        });
      }

      if (/\b(?:raw_user_meta_data|user_metadata)\b/i.test(statement.masked)) {
        const metadataMatch = statement.masked.match(/\b(?:raw_user_meta_data|user_metadata)\b/i);
        const authorizationContext =
          /\bauth\.jwt\s*\(\)\s*->>?\s*'user_metadata'/i.test(statement.masked) ||
          /\b(?:admin|is_admin|superuser|permission|role)\b/i.test(statement.masked);
        if (authorizationContext && metadataMatch) {
          const findingLine = statement.startLine + countNewlines(statement.masked.slice(0, metadataMatch.index));
          addFinding({
            ruleId: "RLS004",
            severity: RULES.RLS004.severity,
            title: RULES.RLS004.title,
            line: findingLine,
            snippet: snippetAtLine(sourceLines, findingLine),
            target: "user_metadata",
            message:
              "Authorization logic depends on user-editable metadata (user_metadata or raw_user_meta_data).",
            fix:
              "Move roles to server-controlled app_metadata or an org_members RBAC table; never trust raw_user_meta_data for admin checks.",
          });
        }
      }
    }
  }

  function analyzeCodeLines(detectionLines, displayLines, addFinding) {
    const serviceKeyName = /(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)SUPABASE_SERVICE_ROLE_KEY\b/i;
    const serviceKeyHardcoded =
      /\bSUPABASE_SERVICE_ROLE_KEY\b\s*(?:=|:)\s*['"`]([^'"`]{8,})['"`]/i;
    const jwtPattern = /\beyJ[A-Za-z0-9_-]{6,}\.([A-Za-z0-9_-]{6,})\.[A-Za-z0-9_-]{6,}\b/g;

    for (let index = 0; index < detectionLines.length; index += 1) {
      const lineText = detectionLines[index];
      const lineNumber = index + 1;
      const trimmed = lineText.trim();
      if (!trimmed) continue;

      const publicKeyMatch = lineText.match(serviceKeyName);
      const hardcodedMatch = lineText.match(serviceKeyHardcoded);
      if (publicKeyMatch) {
        addFinding({
          ruleId: "RLS003",
          severity: RULES.RLS003.severity,
          title: RULES.RLS003.title,
          line: lineNumber,
          snippet: snippetAtLine(displayLines, lineNumber),
          target: "SUPABASE_SERVICE_ROLE_KEY",
          message: "Client-exposed environment variable " + publicKeyMatch[0] + " can ship a service_role key to browsers.",
          fix:
            "Delete this public variable, rotate the service_role key, and use only the anon key in client bundles.",
        });
      } else if (hardcodedMatch && !PLACEHOLDER_VALUE.test(hardcodedMatch[1])) {
        addFinding({
          ruleId: "RLS003",
          severity: RULES.RLS003.severity,
          title: RULES.RLS003.title,
          line: lineNumber,
          snippet: snippetAtLine(displayLines, lineNumber),
          target: "SUPABASE_SERVICE_ROLE_KEY",
          message: "A literal SUPABASE_SERVICE_ROLE_KEY value is embedded in source or configuration.",
          fix:
            "Remove the literal, rotate the service_role key, and load it only from a server-side secret manager.",
        });
      }

      jwtPattern.lastIndex = 0;
      let jwtMatch = jwtPattern.exec(lineText);
      while (jwtMatch) {
        const payload = decodeJwtPayload(jwtMatch[1]);
        if (payload && payload.role === "service_role") {
          addFinding({
            ruleId: "RLS003",
            severity: RULES.RLS003.severity,
            title: RULES.RLS003.title,
            line: lineNumber,
            snippet: snippetAtLine(displayLines, lineNumber),
            target: "service_role JWT",
            message: "A JWT with role=service_role is embedded in client-side or configuration text.",
            fix:
              "Revoke and rotate this key immediately; never bundle service_role credentials into client code or public env vars.",
          });
          break;
        }
        jwtMatch = jwtPattern.exec(lineText);
      }

      if (/\b(?:raw_user_meta_data|user_metadata)\b/i.test(lineText)) {
        const windowStart = Math.max(0, index - 2);
        const windowEnd = Math.min(detectionLines.length, index + 3);
        const windowText = detectionLines.slice(windowStart, windowEnd).join("\n");
        if (/\b(?:admin|is_admin|superuser|permission|role)\b/i.test(windowText)) {
          addFinding({
            ruleId: "RLS004",
            severity: RULES.RLS004.severity,
            title: RULES.RLS004.title,
            line: lineNumber,
            snippet: snippetAtLine(displayLines, lineNumber),
            target: "user_metadata",
            message: "Authorization decision reads user-editable user_metadata or raw_user_meta_data.",
            fix:
              "Use server-controlled app_metadata or check membership in an org_members table instead.",
          });
        }
      }
    }
  }

  function analyze(source, options) {
    const settings = options || {};
    const text = String(source || "");
    const sourceLines = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
    const lineStarts = buildLineStarts(text.replace(/\r\n/g, "\n").replace(/\r/g, "\n"));
    const statements = splitSqlStatements(
      text.replace(/\r\n/g, "\n").replace(/\r/g, "\n"),
      lineStarts
    );
    const findings = [];
    const seen = new Set();

    function addFinding(finding) {
      const key = [
        finding.ruleId,
        finding.line,
        finding.target || "",
        finding.policyName || "",
        finding.snippet || "",
      ].join("|");
      if (seen.has(key)) return;
      seen.add(key);
      findings.push(finding);
    }

    if (statements.length > 0) {
      analyzeSqlStatements(text, sourceLines, statements, addFinding);
    }
    const normalizedSource = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const codeDetectionText = maskCodeComments(maskSqlComments(normalizedSource));
    analyzeCodeLines(codeDetectionText.split("\n"), sourceLines, addFinding);

    findings.sort(function (left, right) {
      if (left.line !== right.line) return left.line - right.line;
      const severityDiff =
        (SEVERITY_ORDER[left.severity] ?? 99) - (SEVERITY_ORDER[right.severity] ?? 99);
      if (severityDiff !== 0) return severityDiff;
      return left.ruleId.localeCompare(right.ruleId);
    });

    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, total: findings.length };
    let penalty = 0;
    for (const finding of findings) {
      counts[finding.severity] = (counts[finding.severity] || 0) + 1;
      penalty += SEVERITY_WEIGHTS[finding.severity] || 0;
    }
    const score = Math.max(0, 100 - penalty);
    const grade =
      score >= 95
        ? "Hardened"
        : score >= 70
          ? "Needs review"
          : score >= 40
            ? "High risk"
            : "Critical exposure";

    const analysis = {
      sourceName: settings.sourceName || "Pasted SQL / TS / env",
      score,
      grade,
      counts,
      findings,
    };
    analysis.fixSql = buildFixSql(analysis);
    return analysis;
  }

  function buildFixSql(analysis) {
    const findings = (analysis && analysis.findings) || [];
    const lines = [
      "-- Vidchemy RLS minimal fix draft",
      "-- Review every statement in a staging database before production. Static guidance is not a penetration test.",
      "",
    ];
    if (findings.length === 0) {
      lines.push("-- No static issues found by the six RLS rules.");
      return lines.join("\n");
    }

    for (const finding of findings) {
      if (finding.ruleId === "RLS001") {
        lines.push("-- RLS001 line " + finding.line + ": enable RLS on " + finding.target);
        lines.push("ALTER TABLE " + finding.target + " ENABLE ROW LEVEL SECURITY;");
        lines.push("");
      } else if (finding.ruleId === "RLS002") {
        lines.push(
          "-- RLS002 line " +
            finding.line +
            ": replace broad policy " +
            finding.policyName +
            " on " +
            finding.target +
            "."
        );
        lines.push(
          '-- DROP POLICY IF EXISTS "' +
            finding.policyName +
            '" ON ' +
            finding.target +
            ";"
        );
        lines.push("-- CREATE POLICY " + finding.policyName + "_scoped ON " + finding.target);
        lines.push("--   FOR SELECT TO authenticated");
        lines.push("--   USING (auth.uid() = user_id); -- replace user_id with your owner/tenant column");
        lines.push("");
      } else if (finding.ruleId === "RLS003") {
        lines.push(
          "-- RLS003 line " +
            finding.line +
            ": rotate the exposed service_role key, remove it from client bundles, and redeploy."
        );
        lines.push("");
      } else if (finding.ruleId === "RLS004") {
        lines.push(
          "-- RLS004 line " +
            finding.line +
            ": replace user_metadata/raw_user_meta_data authorization with server-controlled app_metadata or org_members."
        );
        lines.push("");
      } else if (finding.ruleId === "RLS005") {
        lines.push("-- RLS005 line " + finding.line + ": pin search_path on the SECURITY DEFINER function.");
        if (finding.signature) {
          lines.push("ALTER FUNCTION " + finding.signature + " SET search_path = public, pg_temp;");
        } else {
          lines.push("-- ALTER FUNCTION <function_signature> SET search_path = public, pg_temp;");
        }
        lines.push("");
      } else if (finding.ruleId === "RLS006") {
        lines.push(
          "-- RLS006 line " +
            finding.line +
            ": scope storage policy " +
            finding.policyName +
            " on storage.objects to a user-owned folder."
        );
        lines.push(
          '-- DROP POLICY IF EXISTS "' + finding.policyName + '" ON storage.objects;'
        );
        lines.push(
          '-- CREATE POLICY "' + finding.policyName + '_owner_only" ON storage.objects FOR SELECT TO authenticated'
        );
        lines.push(
          "--   USING (bucket_id = '<private-bucket>' AND (storage.foldername(name))[1] = (select auth.uid())::text);"
        );
        lines.push("");
      }
    }

    return lines.join("\n").trimEnd();
  }

  function escapeMarkdownSnippet(snippet) {
    return String(snippet || "").replace(/`/g, "'");
  }

  function toMarkdownReport(analysis, options) {
    const settings = options || {};
    const generatedAt = settings.generatedAt || new Date().toISOString();
    const counts = analysis.counts;
    const lines = [
      "# Vidchemy RLS Audit Report",
      "",
      "- **Generated:** " + generatedAt,
      "- **Source:** " + (settings.sourceName || analysis.sourceName || "Pasted SQL / TS / env"),
      "- **Risk score:** **" + analysis.score + "/100** (" + analysis.grade + ")",
      "- **Findings:** " +
        counts.total +
        " total — " +
        counts.CRITICAL +
        " critical, " +
        counts.HIGH +
        " high, " +
        counts.MEDIUM +
        " medium",
      "",
      "> 100% browser-local static review. No source code was uploaded. This report is a defensive coding aid, not a substitute for a professional penetration test.",
      "",
      "## Findings",
      "",
    ];

    if (analysis.findings.length === 0) {
      lines.push("No issues were detected by rules RLS001–RLS006.");
      lines.push("");
    } else {
      analysis.findings.forEach(function (finding, index) {
        lines.push(
          "### " +
            (index + 1) +
            ". [" +
            finding.severity +
            "] " +
            finding.ruleId +
            " — " +
            finding.title
        );
        lines.push("- **Line:** " + finding.line);
        lines.push("- **Snippet:** `" + escapeMarkdownSnippet(finding.snippet) + "`");
        lines.push("- **Detail:** " + finding.message);
        lines.push("- **Fix:** " + finding.fix);
        lines.push("");
      });
    }

    lines.push("## Minimal Fix SQL Draft", "");
    lines.push("```sql");
    lines.push(analysis.fixSql);
    lines.push("```", "");
    lines.push("---");
    lines.push("_Generated locally by Vidchemy RLS Audit — https://kits.vidchemy.com/rls-audit/_");
    return lines.join("\n");
  }

  const PRESETS = Object.freeze({
    vibe: {
      id: "vibe",
      label: "Vibe-Coded SaaS (6 Critical Leaks)",
      description: "A realistic AI-generated launch: exactly 6 critical leaks plus high/medium findings.",
      code: `-- Frontend config accidentally bundled into the client
VITE_SUPABASE_SERVICE_ROLE_KEY=client-bundle-demo-value
const fallbackAdminJwt = 'eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoiZGVtbyJ9.demo-signature-not-real';

-- migrations/001_vibe_launch.sql
CREATE TABLE public.profiles (
  id uuid PRIMARY KEY,
  email text
);

CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  user_id uuid,
  total_cents bigint
);

ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE POLICY "projects_read_all" ON public.projects
  FOR SELECT USING (true);

CREATE POLICY "projects_write_any_login" ON public.projects
  FOR INSERT WITH CHECK (auth.role() = 'authenticated');

CREATE POLICY "admins_see_everything" ON public.invoices
  FOR SELECT USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

CREATE OR REPLACE FUNCTION public.export_all_invoices()
RETURNS SETOF public.invoices
LANGUAGE sql
SECURITY DEFINER
AS $$ SELECT * FROM public.invoices; $$;

CREATE POLICY "avatars_public_read" ON storage.objects
  FOR SELECT USING (bucket_id = 'avatars');`,
    },
    b2b: {
      id: "b2b",
      label: "Multi-Tenant B2B (Broken Org Isolation)",
      description: "RLS is enabled, but broad policies and user-edited metadata allow cross-org access.",
      code: `-- migrations/010_org_workspace.sql
CREATE TABLE public.org_members (
  org_id uuid NOT NULL,
  user_id uuid NOT NULL,
  role text NOT NULL DEFAULT 'member'
);
ALTER TABLE public.org_members ENABLE ROW LEVEL SECURITY;

CREATE TABLE public.projects (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  name text
);
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE TABLE public.audit_exports (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL,
  requested_by uuid NOT NULL
);

CREATE POLICY "members_read_self" ON public.org_members
  FOR SELECT USING (auth.uid() = user_id);

CREATE POLICY "projects_any_authenticated" ON public.projects
  FOR SELECT USING (auth.role() = 'authenticated' AND org_id IS NOT NULL);

CREATE POLICY "org_admin_metadata_override" ON public.projects
  FOR ALL USING ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');

CREATE OR REPLACE FUNCTION public.current_org_id()
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
  SELECT org_id FROM public.org_members WHERE user_id = auth.uid() LIMIT 1;
$$;

CREATE POLICY "client_docs_read" ON storage.objects
  FOR SELECT USING (bucket_id = 'client-documents');`,
    },
    hardened: {
      id: "hardened",
      label: "Hardened Production Schema (0 Issues)",
      description: "Server-side membership checks, pinned SECURITY DEFINER search_path, and user-owned storage folders.",
      code: `-- migrations/020_hardened_production.sql
CREATE TABLE public.organizations (
  id uuid PRIMARY KEY,
  name text NOT NULL,
  created_by uuid NOT NULL
);

CREATE TABLE public.org_members (
  org_id uuid NOT NULL REFERENCES public.organizations(id),
  user_id uuid NOT NULL,
  role text NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
  PRIMARY KEY (org_id, user_id)
);

CREATE TABLE public.projects (
  id uuid PRIMARY KEY,
  org_id uuid NOT NULL REFERENCES public.organizations(id),
  owner_id uuid NOT NULL,
  name text NOT NULL
);

ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.org_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.is_org_member(target_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.org_members
    WHERE org_members.org_id = target_org_id
      AND org_members.user_id = auth.uid()
  );
$$;

CREATE POLICY "organizations_member_read" ON public.organizations
  FOR SELECT TO authenticated
  USING (public.is_org_member(id));

CREATE POLICY "members_read_own_rows" ON public.org_members
  FOR SELECT TO authenticated
  USING (auth.uid() = user_id);

CREATE POLICY "projects_member_read" ON public.projects
  FOR SELECT TO authenticated
  USING (public.is_org_member(org_id));

CREATE POLICY "projects_owner_insert" ON public.projects
  FOR INSERT TO authenticated
  WITH CHECK (auth.uid() = owner_id AND public.is_org_member(org_id));

CREATE POLICY "projects_owner_update" ON public.projects
  FOR UPDATE TO authenticated
  USING (auth.uid() = owner_id AND public.is_org_member(org_id))
  WITH CHECK (auth.uid() = owner_id AND public.is_org_member(org_id));

CREATE POLICY "projects_owner_delete" ON public.projects
  FOR DELETE TO authenticated
  USING (auth.uid() = owner_id AND public.is_org_member(org_id));

CREATE POLICY "private_docs_owner_read" ON storage.objects
  FOR SELECT TO authenticated
  USING (
    bucket_id = 'private-documents'
    AND (storage.foldername(name))[1] = (select auth.uid())::text
  );

CREATE POLICY "private_docs_owner_write" ON storage.objects
  FOR INSERT TO authenticated
  WITH CHECK (
    bucket_id = 'private-documents'
    AND (storage.foldername(name))[1] = (select auth.uid())::text
  );`,
    },
  });

  return {
    RULES,
    SEVERITY_WEIGHTS,
    PRESETS,
    PRESET_ORDER: ["vibe", "b2b", "hardened"],
    analyze,
    buildFixSql,
    toMarkdownReport,
    decodeJwtPayload,
  };
});
