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

export const browserRules = {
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
