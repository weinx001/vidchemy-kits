/**
 * Vidchemy Quote — Browser-Local Deterministic B2B Quote & SOW Engine
 * Pure integer-cent arithmetic (zero float drift), margin-floor guardrails,
 * and instant printable HTML + Markdown SOW export.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.VidchemyQuote = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  function toCents(val) {
    const n = Number(val);
    if (!Number.isFinite(n)) return 0;
    return Math.round(n * 100);
  }

  function formatMoney(cents) {
    const neg = cents < 0;
    const abs = Math.abs(cents);
    const whole = Math.floor(abs / 100);
    const frac = String(abs % 100).padStart(2, "0");
    return (neg ? "-$" : "$") + whole.toLocaleString("en-US") + "." + frac;
  }

  function computeQuote(input) {
    const items = Array.isArray(input.items) ? input.items : [];
    const rushPct = Math.max(0, Number(input.rushPct || 0));
    const taxPct = Math.max(0, Number(input.taxPct || 0));
    const discountPct = Math.min(80, Math.max(0, Number(input.discountPct || 0)));
    const minMarginPct = Math.max(0, Number(input.minMarginPct ?? 30));

    let subtotalCents = 0;
    let totalCostCents = 0;
    const computedItems = [];
    const flags = [];

    for (const raw of items) {
      const qty = Math.max(0, Number(raw.qty || 0));
      const unitPriceCents = toCents(raw.unitPrice || 0);
      const unitCostCents = toCents(raw.unitCost || 0);
      const confidence = raw.confidence === undefined ? 1.0 : Number(raw.confidence);
      const lineTotalCents = Math.round(qty * unitPriceCents);
      const lineCostCents = Math.round(qty * unitCostCents);

      subtotalCents += lineTotalCents;
      totalCostCents += lineCostCents;

      if (confidence < 0.6) {
        flags.push("Low extraction confidence (" + confidence.toFixed(2) + ") on: " + (raw.name || "Untitled item"));
      }
      computedItems.push({
        sku: raw.sku || "CUSTOM",
        name: raw.name || "Line Item",
        qty,
        unitPriceCents,
        unitCostCents,
        lineTotalCents,
        lineCostCents,
        confidence,
      });
    }

    const rushCents = Math.round((subtotalCents * rushPct) / 100);
    const preDiscountCents = subtotalCents + rushCents;
    const discountCents = Math.round((preDiscountCents * discountPct) / 100);
    const netBeforeTaxCents = preDiscountCents - discountCents;
    const taxCents = Math.round((netBeforeTaxCents * taxPct) / 100);
    const grandTotalCents = netBeforeTaxCents + taxCents;

    const grossProfitCents = netBeforeTaxCents - totalCostCents;
    const grossMarginPct = netBeforeTaxCents > 0 ? (grossProfitCents / netBeforeTaxCents) * 100 : 0;

    if (netBeforeTaxCents > 0 && grossMarginPct < minMarginPct) {
      flags.push(
        "Gross margin " +
          grossMarginPct.toFixed(1) +
          "% is below floor (" +
          minMarginPct.toFixed(1) +
          "%) — human approval required"
      );
    }

    const approvalStatus = flags.length > 0 ? "HUMAN_REVIEW_REQUIRED" : "READY_FOR_DRAFT";

    return {
      quoteNo: input.quoteNo || "VQ-2027-001",
      clientName: input.clientName || "Client Company",
      projectName: input.projectName || "Scope of Work",
      validDays: Number(input.validDays || 14),
      items: computedItems,
      subtotalCents,
      rushPct,
      rushCents,
      discountPct,
      discountCents,
      netBeforeTaxCents,
      taxPct,
      taxCents,
      grandTotalCents,
      totalCostCents,
      grossProfitCents,
      grossMarginPct,
      minMarginPct,
      flags,
      approvalStatus,
    };
  }

  function toMarkdownSOW(q) {
    const lines = [
      "# Proposal & Scope of Work — " + q.projectName,
      "",
      "- **Quote No:** `" + q.quoteNo + "`",
      "- **Prepared For:** " + q.clientName,
      "- **Validity:** " + q.validDays + " days",
      "- **Gate Status:** `" + q.approvalStatus + "` (Draft-Only · Never Auto-Sent)",
      "",
      "## Line-Item Breakdown",
      "",
      "| SKU | Deliverable | Qty | Unit Price | Line Total |",
      "| :--- | :--- | :---: | :---: | :---: |",
    ];
    for (const it of q.items) {
      lines.push(
        "| `" +
          it.sku +
          "` | " +
          it.name +
          " | " +
          it.qty +
          " | " +
          formatMoney(it.unitPriceCents) +
          " | " +
          formatMoney(it.lineTotalCents) +
          " |"
      );
    }
    lines.push(
      "",
      "## Financial Summary",
      "- **Subtotal:** " + formatMoney(q.subtotalCents),
      "- **Rush Surcharge (" + q.rushPct + "%):** " + formatMoney(q.rushCents),
      "- **Discount (" + q.discountPct + "%):** -" + formatMoney(q.discountCents),
      "- **Tax (" + q.taxPct + "%):** " + formatMoney(q.taxCents),
      "- **Grand Total:** **" + formatMoney(q.grandTotalCents) + "**",
      ""
    );
    if (q.flags.length) {
      lines.push("## Internal Review Flags (Remove Before Sending to Client)");
      for (const f of q.flags) lines.push("- [!] " + f);
      lines.push("");
    }
    lines.push("---", "_Generated deterministically via Vidchemy Quote (https://kits.vidchemy.com/quote/)_");
    return lines.join("\n");
  }

  const PRESETS = {
    agency: {
      quoteNo: "VQ-2027-104",
      clientName: "Apex Growth Partners",
      projectName: "n8n Lead Qualification & CRM Automation Sprint",
      rushPct: 15,
      discountPct: 0,
      taxPct: 0,
      minMarginPct: 35,
      items: [
        { sku: "AUTO-DISC", name: "Workflow Architecture & API Audit", qty: 1, unitPrice: 1200, unitCost: 420, confidence: 0.95 },
        { sku: "N8N-BUILD", name: "12-Node n8n Pipeline + Slack Approval Gate", qty: 1, unitPrice: 2800, unitCost: 1100, confidence: 0.92 },
        { sku: "QA-HAND", name: "Regression Test Suite & Team Handover", qty: 1, unitPrice: 850, unitCost: 300, confidence: 0.88 },
      ],
    },
    autowrap: {
      quoteNo: "AC-2027-911",
      clientName: "West Coast Exotic Detailing",
      projectName: "Porsche 992 Full Satin Wrap + Ceramic + AI Visual Preview",
      rushPct: 10,
      discountPct: 5,
      taxPct: 8.25,
      minMarginPct: 32,
      items: [
        { sku: "WRP-FULL", name: "Full-Body Satin British Racing Green Vinyl Wrap", qty: 1, unitPrice: 4200, unitCost: 2350, confidence: 0.96 },
        { sku: "CER-PRO", name: "9H Ceramic Topcoat (Body + Glass)", qty: 1, unitPrice: 950, unitCost: 310, confidence: 0.94 },
        { sku: "VIS-3D", name: "4K Pre-Wrap Color & Wheel Studio Visualization", qty: 1, unitPrice: 299, unitCost: 45, confidence: 0.99 },
      ],
    },
    lowmargin: {
      quoteNo: "VQ-2027-WARN",
      clientName: "Rush Mfg Corp",
      projectName: "Custom CAD & CNC Tolerance Audit (Margin Warning Demo)",
      rushPct: 0,
      discountPct: 25,
      taxPct: 0,
      minMarginPct: 30,
      items: [
        { sku: "CAD-REV", name: "Assembly Tolerance Stack-Up Review", qty: 12, unitPrice: 150, unitCost: 105, confidence: 0.52 },
        { sku: "CNC-FIX", name: "Fixture Redesign Package", qty: 1, unitPrice: 1400, unitCost: 980, confidence: 0.84 },
      ],
    },
  };

  return { toCents, formatMoney, computeQuote, toMarkdownSOW, PRESETS };
});
