/**
 * Vidchemy Reconcile — Browser-Local Deterministic Payout Reconciliation Engine
 * Zero external dependencies. Exact integer-cent arithmetic (zero IEEE-754 float drift).
 * Compatible with both Browser (window.VidchemyReconcile) and Node.js (module.exports).
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.VidchemyReconcile = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  function parseCents(raw) {
    if (raw === null || raw === undefined) return 0;
    let s = String(raw).trim();
    if (!s || s === "-" || s === "--") return 0;
    let negative = false;
    if (s.startsWith("(") && s.endsWith(")")) {
      negative = true;
      s = s.slice(1, -1).trim();
    }
    s = s.replace(/[$€£¥,\s]/g, "");
    if (s.startsWith("-")) {
      negative = !negative;
      s = s.slice(1);
    } else if (s.startsWith("+")) {
      s = s.slice(1);
    }
    if (!/^\d+(\.\d+)?$/.test(s)) {
      throw new Error("Invalid currency value: " + JSON.stringify(raw));
    }
    const parts = s.split(".");
    const whole = parseInt(parts[0], 10);
    const fracStr = (parts[1] || "").padEnd(3, "0");
    let cents = parseInt(fracStr.slice(0, 2), 10);
    if (parseInt(fracStr[2], 10) >= 5) {
      cents += 1;
    }
    const total = whole * 100 + cents;
    return negative ? -total : total;
  }

  function formatMoney(cents, includeSign) {
    const neg = cents < 0;
    const abs = Math.abs(cents);
    const whole = Math.floor(abs / 100);
    const frac = String(abs % 100).padStart(2, "0");
    const formatted = whole.toLocaleString("en-US") + "." + frac;
    if (neg) return "-$" + formatted;
    if (includeSign && cents > 0) return "+$" + formatted;
    return "$" + formatted;
  }

  function formatDecimal(cents) {
    const neg = cents < 0;
    const abs = Math.abs(cents);
    const whole = Math.floor(abs / 100);
    const frac = String(abs % 100).padStart(2, "0");
    return (neg ? "-" : "") + whole + "." + frac;
  }

  function parseCSV(text) {
    const cleaned = String(text || "").replace(/^\uFEFF/, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const rows = [];
    let row = [];
    let cell = "";
    let inQuotes = false;

    for (let i = 0; i < cleaned.length; i++) {
      const ch = cleaned[i];
      if (inQuotes) {
        if (ch === '"') {
          if (cleaned[i + 1] === '"') {
            cell += '"';
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          cell += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ",") {
        row.push(cell.trim());
        cell = "";
      } else if (ch === "\n") {
        row.push(cell.trim());
        if (row.some((v) => v !== "")) rows.push(row);
        row = [];
        cell = "";
      } else {
        cell += ch;
      }
    }
    row.push(cell.trim());
    if (row.some((v) => v !== "")) rows.push(row);
    if (rows.length < 2) return [];

    const headers = rows[0].map((h) => h.trim());
    return rows.slice(1).map((vals) => {
      const obj = {};
      for (let j = 0; j < headers.length; j++) {
        obj[headers[j]] = vals[j] !== undefined ? vals[j].trim() : "";
      }
      return obj;
    });
  }

  function pickField(obj, aliases) {
    const keys = Object.keys(obj);
    for (const alias of aliases) {
      const normAlias = alias.toLowerCase().replace(/[^a-z0-9]/g, "");
      for (const k of keys) {
        if (k.toLowerCase().replace(/[^a-z0-9]/g, "") === normAlias) {
          return obj[k];
        }
      }
    }
    return "";
  }

  function detectChannel(row, fallbackChannel) {
    const raw = pickField(row, ["channel", "platform", "source"]);
    if (raw) return raw.toLowerCase();
    const keys = Object.keys(row).map((k) => k.toLowerCase());
    if (keys.some((k) => k.includes("shopify") || k === "charges")) return "shopify";
    if (keys.some((k) => k.includes("etsy") || k.includes("fees & taxes"))) return "etsy";
    if (keys.some((k) => k.includes("stripe") || k.includes("automatic payout"))) return "stripe";
    return fallbackChannel || "ecommerce";
  }

  function normalizePayoutRows(rawRows, fallbackChannel) {
    return rawRows.map((r, idx) => {
      const channel = detectChannel(r, fallbackChannel);
      const payoutId =
        pickField(r, ["payout_id", "payout id", "id", "reference", "statement_id", "transfer_id"]) ||
        channel.toUpperCase().slice(0, 3) + "-ROW-" + String(idx + 1).padStart(3, "0");
      const payoutDate =
        pickField(r, ["payout_date", "payout date", "date", "arrival_date", "created"]) || "2026-12-01";
      const currency = (pickField(r, ["currency", "curr"]) || "USD").toUpperCase();

      const grossCents = parseCents(
        pickField(r, ["gross_sales", "gross sales", "charges", "gross", "sales", "amount_gross"])
      );
      const refundsRaw = parseCents(pickField(r, ["refunds", "refund", "returns"]));
      const refundsCents = Math.abs(refundsRaw);

      const feesRaw = parseCents(
        pickField(r, ["fees", "fee", "processing_fees", "fees & taxes", "transaction_fees"])
      );
      const feesCents = Math.abs(feesRaw);

      const adjustmentsCents = parseCents(
        pickField(r, ["adjustments", "adjustment", "reserves", "reserve", "other"])
      );

      // Expected net = Gross - Refunds - Fees + Adjustments
      const expectedNetCents = grossCents - refundsCents - feesCents + adjustmentsCents;

      return {
        channel,
        payoutId,
        payoutDate,
        currency,
        grossCents,
        refundsCents,
        adjustmentsCents,
        feesCents,
        expectedNetCents,
      };
    });
  }

  function normalizeBankMap(rawBankRows) {
    const map = {};
    for (const r of rawBankRows) {
      const payoutId = pickField(r, ["payout_id", "payout id", "reference", "description", "id"]);
      if (!payoutId) continue;
      const amountCents = parseCents(pickField(r, ["deposit_amount", "amount", "credit", "deposit", "net"]));
      map[payoutId] = (map[payoutId] || 0) + amountCents;
    }
    return map;
  }

  function reconcile(payoutCsvText, bankCsvText, options) {
    const opts = options || {};
    const toleranceCents = typeof opts.toleranceCents === "number" ? opts.toleranceCents : 1; // +/- $0.01
    const payoutRaw = parseCSV(payoutCsvText);
    if (!payoutRaw.length) {
      throw new Error("No payout rows found. Please provide a valid CSV with header + data rows.");
    }
    const bankRaw = bankCsvText && bankCsvText.trim() ? parseCSV(bankCsvText) : [];
    const payouts = normalizePayoutRows(payoutRaw, opts.defaultChannel);
    const bankMap = normalizeBankMap(bankRaw);
    const hasBankFile = Object.keys(bankMap).length > 0;

    const results = [];
    const totals = {
      count: 0,
      grossCents: 0,
      refundsCents: 0,
      adjustmentsCents: 0,
      feesCents: 0,
      expectedNetCents: 0,
      bankDepositedCents: 0,
      varianceCents: 0,
      matchedCount: 0,
      anomalyCount: 0,
      inTransitCount: 0,
      clawbackCount: 0,
    };

    for (const p of payouts) {
      const hasDeposit = Object.prototype.hasOwnProperty.call(bankMap, p.payoutId);
      const bankCents = hasDeposit ? bankMap[p.payoutId] : null;
      let status = "MATCHED";
      let varianceCents = 0;
      let note = "Exact cent match with bank deposit";

      if (p.expectedNetCents < 0) {
        status = "NEGATIVE_CLAWBACK";
        varianceCents = hasDeposit ? bankCents - p.expectedNetCents : 0;
        note = "Refunds exceed gross sales — platform clawback/debit expected";
        totals.clawbackCount += 1;
      } else if (!hasBankFile) {
        status = "PENDING_BANK";
        note = "No bank CSV loaded — upload bank deposits to verify cash arrival";
        totals.inTransitCount += 1;
      } else if (!hasDeposit) {
        status = "IN_TRANSIT";
        varianceCents = -p.expectedNetCents;
        note = "Payout issued by channel but not yet found in bank statement";
        totals.inTransitCount += 1;
      } else {
        varianceCents = bankCents - p.expectedNetCents;
        if (Math.abs(varianceCents) <= toleranceCents) {
          status = "MATCHED";
          totals.matchedCount += 1;
        } else {
          status = "SHORT_PAID_ANOMALY";
          note =
            varianceCents < 0
              ? "Bank deposit short by " + formatMoney(Math.abs(varianceCents)) + " (check rolling reserve or bank fee)"
              : "Bank deposit over by " + formatMoney(varianceCents) + " (check released reserve or FX gain)";
          totals.anomalyCount += 1;
        }
      }

      totals.count += 1;
      totals.grossCents += p.grossCents;
      totals.refundsCents += p.refundsCents;
      totals.adjustmentsCents += p.adjustmentsCents;
      totals.feesCents += p.feesCents;
      totals.expectedNetCents += p.expectedNetCents;
      if (bankCents !== null) totals.bankDepositedCents += bankCents;
      if (status === "SHORT_PAID_ANOMALY") totals.varianceCents += varianceCents;

      results.push({
        ...p,
        bankCents,
        varianceCents,
        status,
        note,
      });
    }

    const journal = buildJournalEntries(results);
    return { results, totals, journal };
  }

  function buildJournalEntries(results) {
    const lines = [];
    let totalDebitsCents = 0;
    let totalCreditsCents = 0;

    function pushLine(date, ref, channel, account, debitCents, creditCents, memo) {
      if (debitCents === 0 && creditCents === 0) return;
      totalDebitsCents += debitCents;
      totalCreditsCents += creditCents;
      lines.push({
        date,
        journalNo: "VR-" + ref,
        channel,
        account,
        debitCents,
        creditCents,
        memo,
      });
    }

    for (const r of results) {
      const ch = r.channel.toUpperCase();
      // Credit Gross Sales
      if (r.grossCents > 0) {
        pushLine(r.payoutDate, r.payoutId, ch, ch + " Gross Sales", 0, r.grossCents, "Gross sales for " + r.payoutId);
      }
      // Debit Refunds
      if (r.refundsCents > 0) {
        pushLine(r.payoutDate, r.payoutId, ch, ch + " Refunds & Returns", r.refundsCents, 0, "Customer refunds");
      }
      // Debit Processing Fees
      if (r.feesCents > 0) {
        pushLine(r.payoutDate, r.payoutId, ch, ch + " Merchant Processing Fees", r.feesCents, 0, "Platform & payment fees");
      }
      // Adjustments / Reserves
      if (r.adjustmentsCents > 0) {
        pushLine(r.payoutDate, r.payoutId, ch, ch + " Adjustments / Reserve Release", 0, r.adjustmentsCents, "Positive adjustment");
      } else if (r.adjustmentsCents < 0) {
        pushLine(r.payoutDate, r.payoutId, ch, ch + " Rolling Reserve Holdback", Math.abs(r.adjustmentsCents), 0, "Reserve holdback");
      }
      // Net Clearing / Cash Settlement
      if (r.expectedNetCents > 0) {
        const clearingAccount =
          r.status === "MATCHED"
            ? "Operating Bank Checking"
            : r.status === "SHORT_PAID_ANOMALY"
            ? ch + " Clearing Account (REVIEW ANOMALY)"
            : ch + " Payouts In Transit";
        pushLine(r.payoutDate, r.payoutId, ch, clearingAccount, r.expectedNetCents, 0, "Expected net settlement (" + r.status + ")");
      } else if (r.expectedNetCents < 0) {
        pushLine(
          r.payoutDate,
          r.payoutId,
          ch,
          ch + " Clawback Payable",
          0,
          Math.abs(r.expectedNetCents),
          "Negative payout balance due to channel"
        );
      }
    }

    const balanced = totalDebitsCents === totalCreditsCents;
    return {
      lines,
      totalDebitsCents,
      totalCreditsCents,
      balanced,
    };
  }

  function csvEscape(v) {
    const s = String(v === null || v === undefined ? "" : v);
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  function toQBOCsv(journal) {
    const header = ["*JournalNo", "*JournalDate", "*AccountName", "Debits", "Credits", "Description"];
    const rows = [header.join(",")];
    for (const l of journal.lines) {
      rows.push(
        [
          l.journalNo,
          l.date,
          l.account,
          l.debitCents ? formatDecimal(l.debitCents) : "",
          l.creditCents ? formatDecimal(l.creditCents) : "",
          l.memo,
        ]
          .map(csvEscape)
          .join(",")
      );
    }
    return rows.join("\n");
  }

  function toXeroCsv(journal) {
    const header = ["*Narration", "*Date", "Description", "*AccountCode", "*TaxRate", "*Amount"];
    const rows = [header.join(",")];
    for (const l of journal.lines) {
      // Xero manual journal: positive = Debit, negative = Credit
      const signedCents = l.debitCents > 0 ? l.debitCents : -l.creditCents;
      rows.push(
        [l.journalNo + " (" + l.channel + ")", l.date, l.memo, l.account, "Tax Exempt", formatDecimal(signedCents)]
          .map(csvEscape)
          .join(",")
      );
    }
    return rows.join("\n");
  }

  function toAuditReportCsv(results) {
    const header = [
      "Channel",
      "Payout ID",
      "Date",
      "Currency",
      "Gross Sales",
      "Refunds",
      "Fees",
      "Adjustments",
      "Expected Net",
      "Bank Deposited",
      "Variance",
      "Status",
      "Audit Note",
    ];
    const rows = [header.join(",")];
    for (const r of results) {
      rows.push(
        [
          r.channel,
          r.payoutId,
          r.payoutDate,
          r.currency,
          formatDecimal(r.grossCents),
          formatDecimal(r.refundsCents),
          formatDecimal(r.feesCents),
          formatDecimal(r.adjustmentsCents),
          formatDecimal(r.expectedNetCents),
          r.bankCents !== null ? formatDecimal(r.bankCents) : "",
          formatDecimal(r.varianceCents),
          r.status,
          r.note,
        ]
          .map(csvEscape)
          .join(",")
      );
    }
    return rows.join("\n");
  }

  const DEMOS = {
    multichannel: {
      label: "Multi-Channel (Shopify + Etsy + Stripe)",
      payouts: [
        "channel,payout_id,payout_date,currency,gross_sales,refunds,adjustments,fees",
        "shopify,SHP-2026-001,2026-12-01,USD,3420.50,120.00,15.00,101.19",
        "etsy,ETS-2026-002,2026-12-02,USD,1180.00,45.00,0.00,76.70",
        "stripe,STR-2026-003,2026-12-03,USD,2490.00,0.00,0.00,72.51",
        "shopify,SHP-2026-004,2026-12-04,USD,210.00,260.00,0.00,6.39",
      ].join("\n"),
      bank: ["payout_id,deposit_amount", "SHP-2026-001,3214.31", "ETS-2026-002,1045.00"].join("\n"),
    },
    shopify: {
      label: "Shopify Payouts + Short-Paid Bank Anomaly",
      payouts: [
        "Payout Date,Payout ID,Currency,Charges,Refunds,Adjustments,Fees",
        "2026-12-05,SHP-8841,USD,8940.00,-310.50,0.00,-264.12",
        "2026-12-08,SHP-8842,USD,6120.25,-95.00,-150.00,-181.40",
        "2026-12-12,SHP-8843,USD,4310.00,0.00,0.00,-128.99",
      ].join("\n"),
      bank: ["payout_id,deposit_amount", "SHP-8841,8365.38", "SHP-8842,5668.85", "SHP-8843,4181.01"].join("\n"),
    },
  };

  return {
    parseCents,
    formatMoney,
    formatDecimal,
    parseCSV,
    reconcile,
    toQBOCsv,
    toXeroCsv,
    toAuditReportCsv,
    DEMOS,
  };
});
