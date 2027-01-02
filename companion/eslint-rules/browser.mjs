// Project lint rules for the dashboard's classic scripts (public/js).

const isCasePath = (node) =>
  (node?.type === "TemplateLiteral" && /^\/cases\/$/.test(node.quasis[0].value.cooked ?? "")) ||
  (node?.type === "BinaryExpression" && node.left.value === "/cases/");

const PAINT =
  /\.(innerHTML|textContent|hidden|className|disabled)\s*=[^=]|\b(render|paint|show|set)[A-Z]\w*\(/;
const GUARD =
  /[cC]aseId\b[^;{}]*[!=]==|[!=]==[^;{}]*[cC]aseId\b|\b(stale|stillCurrent|onScreen|isCurrent|sameCase|staleVisit)\w*\(|\b\w*([gG]en|[gG]eneration|[sS]eq|[tT]oken|[tT]icket|[eE]poch|[vV]isit)\w*\b\s*(\+\+|[!=]==|[<>])|[!=]==\s*\w*([gG]en|[gG]eneration|[sS]eq|[vV]isit)\w*|\bsignal\.aborted\b/;

/** The widest function around `node`, which is where a guard shared by several callbacks sits. */
const outerFunction = (node) => {
  let found = null;
  for (let n = node.parent; n; n = n.parent)
    if (/^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n.type)) {
      if (n.parent?.type === "CallExpression" && n.parent.callee === n) break; // the module's own IIFE
      found = n;
    }
  return found;
};

// What proves the case is still the one asked about. A sequence number alone does not: a late caller
// for the case just left bumps it and owns the panel.
const CASE_CHECK =
  /\b\w*[cC]ase\w*(Id|Gen|Epoch)?\b[^;{}]*[!=]==|[!=]==[^;{}]*\b\w*[cC]ase(Id|Gen|Epoch)?\b|\b\w*(onScreen|OnScreen|[sS]ameCase|[sS]taleVisit|[sS]tillCase|[cC]aseGone|[cC]aseChanged|[sS]witched)\w*\(|\b\w*[vV]isit\w*\b\s*[!=]==|[!=]==\s*\w*[vV]isit\w*|\bsignal\.aborted\b/;
const PAINTS = /\.innerHTML\s*\+?=[^=]|\b(render|paint|draw)([A-Z]\w*)?\(/;
// A request to the server, so that a clipboard write or a timer is not taken for an answer.
const ASKS = /\bfetch\w*\(|\.json\(\)|\b(api|get|load|request)\w*\(|\w+Url\(/i;

const isFunctionNode = (n) =>
  /^(FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n.type);

export const browserRules = {
  // The analyst opens case B, filters, or asks again, and an older answer paints over it. Each
  // continuation that draws is judged by itself, so one guard does not cover its neighbours.
  "stale-paint": {
    meta: {
      type: "problem",
      schema: [],
      messages: {
        stale:
          "This code draws an awaited answer without checking that the case it was asked for is still on screen. Compare the case id (or call the panel's on-screen check) before drawing.",
      },
    },
    create(context) {
      const source = context.sourceCode;
      /** Local names bound to a function that checks the case, such as `const current = () => …`. */
      const checkers = new Set();
      const candidates = [];
      const reported = new Set();

      const aboutACase = (node) => {
        for (let n = node; n; n = n.parent)
          if (isFunctionNode(n)) {
            if (n.parent?.type === "CallExpression" && n.parent.callee === n) return false; // module IIFE
            if (/\bcaseId\b|\bcurrentCaseId\b|\/cases\//.test(source.getText(n))) return true;
          }
        return false;
      };
      const judge = (node, from, to) => {
        const text = source.text.slice(from, to).replace(/\/\/[^\n]*/g, "");
        const paint = PAINTS.exec(text);
        if (paint) candidates.push({ node, before: text.slice(0, paint.index + paint[0].length + 200) });
      };

      return {
        VariableDeclarator(node) {
          if (node.init && isFunctionNode(node.init) && CASE_CHECK.test(source.getText(node.init)))
            checkers.add(node.id.name);
        },
        FunctionDeclaration(node) {
          if (node.id && CASE_CHECK.test(source.getText(node)) && node.body.body.length <= 3)
            checkers.add(node.id.name);
        },
        CallExpression(node) {
          if (node.callee.property?.name !== "then" || !ASKS.test(source.getText(node.callee.object))) return;
          for (const callback of node.arguments.slice(0, 1).filter(isFunctionNode))
            if (aboutACase(callback)) judge(callback, callback.body.range[0], callback.body.range[1]);
        },
        AwaitExpression(node) {
          let fn = node.parent;
          while (fn && !isFunctionNode(fn)) fn = fn.parent;
          if (!fn || reported.has(fn) || !ASKS.test(source.getText(node.argument)) || !aboutACase(fn)) return;
          reported.add(fn);
          judge(fn, node.range[1], fn.range[1]);
        },
        "Program:exit"() {
          for (const { node, before } of candidates) {
            if (CASE_CHECK.test(before)) continue;
            if ([...checkers].some((name) => new RegExp(`\\b${name}\\(`).test(before))) continue;
            context.report({ node, messageId: "stale" });
          }
        },
      };
    },
  },

  // #1777 #2900 #2904 #2937 #2940 #3526 #3534 db28c0b9e 256ae989d cac0078cd cc5fc0a37: the analyst opens case
  // B, and the answer for case A paints over it.
  "case-answer-needs-guard": {
    meta: {
      type: "problem",
      schema: [],
      messages: {
        unguarded:
          "This answer is for one case but is painted without checking that the case is still open. After the await, compare the case id (or the panel's generation) and return when it changed.",
      },
    },
    create(context) {
      const reported = new Set();
      return {
        CallExpression(node) {
          if (node.callee.name !== "fetch" || !isCasePath(node.arguments[0])) return;
          const fn = outerFunction(node);
          if (!fn || reported.has(fn)) return;
          const after = context.sourceCode.text.slice(node.range[1], fn.range[1]);
          if (!PAINT.test(after) || GUARD.test(after)) return;
          reported.add(fn);
          context.report({ node, messageId: "unguarded" });
        },
      };
    },
  },

  // #3494 #3502 #3512 #3634 #3642: a refused read was drawn as "nothing found".
  "no-failure-as-empty": {
    meta: {
      type: "problem",
      schema: [],
      messages: {
        empty:
          "A failed request becomes an empty answer, and the panel says there is nothing. Show the error, or keep what was on screen and say it is old.",
      },
    },
    create(context) {
      const empty = (n) =>
        (n.type === "ArrayExpression" && n.elements.length === 0) ||
        (n.type === "ObjectExpression" && n.properties.length === 0) ||
        (n.type === "Literal" && n.value === null);
      return {
        ConditionalExpression(node) {
          if (node.test.property?.name === "ok" && empty(node.alternate))
            context.report({ node, messageId: "empty" });
        },
      };
    },
  },
};
