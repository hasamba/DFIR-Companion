// A secret stated after its word with a space and no "=" or ":" (#4263): `nmcli … password <value>`, a
// netrc line, a router's `neighbor … password <value>`, `shared secret <value>`. Grading reports these
// (secretSpillRules.ts), so the row reaches the AI, and the masker must know the value.
//
// Stricter than the grading rule on purpose. Grading also fires on a name ("get secret App-Tls-Cert01",
// "password System.Management.Automation.PSCredential"), and a masked name is lost to the analyst's AI.
// So a word is masked only with upper and lower case AND one of ! @ # $ % ^ & * + ~, or a digit and none
// of - . _ / = ( ). Ordinary prose ("password expired for") has neither. A password that is single-case,
// shorter than 12 characters, or words joined by hyphens therefore stays readable. Pure.

/** The words a stated secret follows. */
export const SPACED_SECRET_NOUNS =
  "pass(?:word|wd|phrase)?|pwd|secret|api[_-]?key|api[_-]?token|auth[_-]?token|access[_-]?token";

// The noun, its closing quote, blanks, an opening quote (also \" inside JSON), then one word. Every
// repeat before the word is bounded, and the word is read once: the scan is linear.
const SPACED = new RegExp(
  `(\\b(?:${SPACED_SECRET_NOUNS})\\b["']?[ \\t]{1,16}(?:\\\\{0,8}["'])?)([^\\s"'\`<>]+)`,
  "gi",
);
const TRAILING_PUNCTUATION = /[.,;:)\]}\\]+$/;
const VALUE_MIN = 12;
const NAME_START = /^[$%{<[(/~\\-]/;
const EMAIL = /^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$/;
const PLACEHOLDER_VALUE = /\*{3,}|x{6,}|•{3,}|REDACTED/;

/** Whether a word reads as a password and not as prose, a name, an account or a variable. */
function isStatedSecret(word: string): boolean {
  if (word.length < VALUE_MIN) return false;
  // A backslash is a DOMAIN\name.
  if (NAME_START.test(word) || word.includes("\\") || EMAIL.test(word)) return false;
  if (PLACEHOLDER_VALUE.test(word) || !/[A-Z]/.test(word) || !/[a-z]/.test(word)) return false;
  return /[!@#$%^&*+~]/.test(word) || (/\d/.test(word) && !/[-._/=()]/.test(word));
}

/** Masks a secret that stands after its word and a space. */
export function redactSpacedSecrets(text: string, placeholder: string): string {
  return text.replace(SPACED, (match, lead: string, word: string) => {
    const value = word.replace(TRAILING_PUNCTUATION, "");
    return isStatedSecret(value) ? `${lead}${placeholder}${word.slice(value.length)}` : match;
  });
}
