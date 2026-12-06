-- Migration 198: sys_pii_phone masks international and national numbers whole
-- Date: 2026-12-05
-- Purpose: The pattern migrations/core/063 wrote reads North American numbers
--          and a "+CC" followed by one unbroken run of 6-14 digits. Every other
--          shape was missed or, worse, masked in part, which reads as success
--          (#5108, found on the Hosted connector's redact_sensitive_text):
--            +44 20 7946 0958   -> +44 20 7[PHONE]   (only "946 0958" matched)
--            +91 98765 43210    -> missed            (5+5 grouping)
--            020 7946 0958, (02) 9876 5432, +62 812-3456-7890 -> partial
--          The new pattern is four new alternatives followed by 063's two North
--          American ones, unchanged (063's third, "+CC" and one run of digits,
--          is a case of the first two new ones):
--            0. "+1" with ten digits unbroken, or as +1.ddd.ddd.dddd: the two
--               North American forms 063's alternatives do not read (they read
--               "+1 555-0142", "+1 (415) 555-0142", "+1-415-555-0142");
--            1. any other international number: + and a 1-3 digit country code
--               starting 2-9, an optional "(0)" trunk, an optional parenthesised
--               area code, an optional one-digit area code, then one to six
--               groups of 2-8 digits separated by one space or dash (never a
--               dot), ending at a word boundary. So "+1 234 567 views",
--               "+12 345 678", "+48.8566 2.3522" and "+2 3 4 5 6 7 8" are not
--               numbers (#5122 R3);
--            2. a national number with a trunk 0: "(0x..)" or a 0 and at least
--               two more digits, then one to three groups split by a space or a
--               dash (no dots, so 05.12.2026 is not a number; a first group of
--               at least three digits, so 05-12-2026 is not either);
--            3. an Indian mobile without its prefix: [6-9]dddd dddd (5+5).
--          Alternatives are tried in order at each position, so an international
--          number is read whole from its "+" before any later alternative can
--          read a tail of it. Validation is unchanged in kind: ValidatePhone
--          still requires 7-15 digits and still refuses a match that the word
--          directly before or after it calls a ZIP code, price, balance, id,
--          order, invoice or build number, now as whole words, and a "+" does
--          not override that word (platform/shared/policy/validators.go).
-- Related: #5108, migrations/core/063 (the pattern this replaces).
--
-- WHICH ROW: sys_pii_phone, only where it still carries 063's literal. An
-- organization that rewrote its copy keeps what it wrote.

UPDATE static_policies
   SET pattern = '\+1(?:[0-9]{10}|\.[0-9]{3}\.[0-9]{3}\.[0-9]{4})\b|\+[2-9][0-9]{0,2}(?:[-\s]?\(0\))?(?:[-\s]?\([0-9]{1,4}\))?(?:[-\s]?[0-9])?(?:[-\s]?[0-9]{2,8}){1,6}\b|(?:\(0[0-9]{1,4}\)|\b0[0-9]{2,4})(?:[-\s]?[0-9]{2,8}){1,3}|\b[6-9][0-9]{4}[-\s][0-9]{5}\b|(?:\+?1[-\s.]?)?(?:\(?[0-9]{3}\)?[-\s])?[0-9]{3}[-\s][0-9]{4}\b|[0-9]{3}\.[0-9]{3}\.[0-9]{4}\b',
       updated_at = NOW()
 WHERE policy_id = 'sys_pii_phone'
   AND pattern = '(?:\+?1[-\s.]?)?(?:\(?[0-9]{3}\)?[-\s])?[0-9]{3}[-\s][0-9]{4}\b|[0-9]{3}\.[0-9]{3}\.[0-9]{4}\b|\+[0-9]{1,3}[-\s]?[0-9]{6,14}\b';
