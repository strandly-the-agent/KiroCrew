"""The regex text the built-in denied-command rows are built from.

One word list says which AWS variable names are secret-bearing, so the grep,
awk/sed and printenv rows agree on it. The verbs and command shapes those rows
look for, and the patterns made of them, follow, each beside the reasoning for
its shape.

:mod:`kiro_crew.security.denied_rules_catalog` imports every name its rows use,
and :mod:`kiro_crew.security.denied_rules` is the import path callers read them by.
"""

from __future__ import annotations

# Variable-name words that make an AWS variable secret-BEARING, i.e. printing it
# prints a credential. ``ACCESS`` counts: ``AWS_ACCESS_KEY_ID`` is half of a key
# pair and is the name an exfiltrator selects for first.
_AWS_SECRET_WORDS: tuple[str, ...] = ("SECRET", "SESSION", "SECURITY", "ACCESS")
_AWS_SECRET_VAR_NAMES = r"(?:" + "|".join(_AWS_SECRET_WORDS) + r")"


def _aws_secret_word_prefix_alternation() -> str:
    """Alternation over every PROPER prefix of an :data:`_AWS_SECRET_WORDS` entry.

    ``grep`` selects by SUBSTRING, so ``env | grep AWS_S`` prints
    ``AWS_SECRET_ACCESS_KEY``'s value exactly as ``env | grep AWS_SECRET`` does. A
    selector that only recognised whole words would therefore treat a one-keystroke
    truncation as benign. Matching a truncation is only sound where the operand ENDS
    there, though -- ``AWS_SDK_LOAD_CONFIG`` also begins ``AWS_S`` and leads nowhere
    secret -- which is why the caller pairs this alternation with a boundary
    lookahead and keeps the whole-word alternative separate (a whole word may be
    followed by more name characters, a truncation may not).

    Longest prefix first so the engine settles on the longest match without
    backtracking through the shorter ones.
    """
    prefixes = {word[:i] for word in _AWS_SECRET_WORDS for i in range(1, len(word))}
    return "|".join(sorted(prefixes, key=lambda prefix: (-len(prefix), prefix)))


# The name a text filter selects on, when selecting it can print a credential:
# the bare ``AWS`` / ``AWS_`` prefix (which selects every AWS variable, secrets
# included), a secret-bearing word, or a truncation of one that ends the operand.
# Selecting a named non-secret variable (``AWS_REGION``, ``AWS_PROFILE``,
# ``AWS_SDK_LOAD_CONFIG``) is allowed -- it cannot print a secret.
#
# The boundary classes include DIGITS: ``env | grep AWS1`` selects a variable whose
# name contains ``AWS1``, which no secret-bearing name does, so treating a digit as
# the end of the bare prefix would deny a command that cannot leak.
_AWS_SECRET_WORD_PREFIXES = _aws_secret_word_prefix_alternation()
_AWS_VAR_SELECTOR = (
    r"AWS(?:(?![A-Za-z0-9_])"
    r"|_(?![A-Za-z0-9])"
    rf"|_{_AWS_SECRET_VAR_NAMES}"
    rf"|_(?:{_AWS_SECRET_WORD_PREFIXES})(?![A-Za-z0-9_]))"
)
# grep reads its operand as a plain regex, so ``AWS-`` before a name character is
# a literal, which no secret-bearing name or credential value contains
# (``aws-account-id=``); its selector lets that shape pass, while any other hyphen
# can take a quantifier (``AWS-?``) and still ends the prefix. Only grep gets this.
# Where grep ignores that text instead (a PCRE comment, an optional group, a
# bracket), the rest of the pattern is judged as main judges it with a plain word.
# awk EVALUATES ``AWS-x`` as code on the variable ``AWS``, and sed lets ANY
# character delimit a regex address or an ``s`` command (``\-AWS-p`` is the regex
# ``AWS``), so a ``-`` in sed text cannot be read as a literal; both keep the
# boundary above.
_AWS_TEXT_VAR_SELECTOR = _AWS_VAR_SELECTOR.replace(
    r"AWS(?:(?![A-Za-z0-9_])", r"AWS(?:(?![A-Za-z0-9_]|-[A-Za-z0-9_])", 1
)

# Spellings that DUMP the environment. ``environ`` is one because
# ``/proc/<pid>/environ`` IS the process environment under a path, and ``typeset``
# because with no operand it prints every variable WITH its value. Both are here
# explicitly rather than by accident: a substring matcher caught them only because
# ``environ`` contains ``env`` and ``typeset`` contains ``set``, so bounding the
# verb as a word -- which is what stops ``pyenv``, ``dotenv``, ``src/environment``
# and ``settings.py`` from counting -- would otherwise DROP two real dumps.
# Longest spelling first so the alternation settles on ``environ`` rather than on
# the ``env`` prefix inside it.
_ENV_DUMP_VERBS = r"(?:environ|printenv|typeset|export\s+-p|env|set)"

# An environment dump PIPED through a text filter that selects AWS variables.
# Backs the disableable ``credential-exfil-env-grep-aws`` rule, which the always-on
# keystone re-enforces by id (``_ENV_CRED_SHARED_RULE_IDS``) so the two tiers cannot
# drift apart.
#
# The narrowing this rule carries over a plain substring match is entirely in its
# two anchors, because those are the two an attacker cannot rewrite around:
# * the dump verb must both BEGIN and END a word (``(?<![\w-])`` / ``(?!\w)``), so
#   ``unset``, ``offset``, ``pyenv``, ``dotenv``, ``virtualenv``,
#   ``src/environment`` and ``settings.py`` are not dumps. A ``.`` or ``/`` before
#   the verb is deliberately allowed: ``/usr/bin/env``, ``/bin/printenv`` and
#   ``/proc/self/environ`` are the same dumps under a path and are the most
#   ordinary spelling of the command. The filter word is bounded on BOTH sides, so
#   ``'grep'`` and ``/usr/bin/grep`` count while ``grepfoo`` and the ``sed`` in ``used``
#   do not; the prefixed spellings (``egrep``, ``gawk``, ``gsed``) are listed for it;
# * the selector must be a name whose selection can PRINT a credential
#   (``_AWS_VAR_SELECTOR``) -- ``env | grep AWS_REGION`` cannot, and is allowed.
# A ``|`` must appear between the dump and the filter, which is what keeps ``env``
# as a wrapper (``env FOO=1 cmd``), ``set -e; grep AWS_ file.txt`` and
# ``cat .env; grep AWS_ config.py`` out.
#
# The gaps are deliberately plain ``.*`` -- ordered existence across the text (the
# matcher crosses line breaks), with no statement or pipeline-stage scoping.
# A statement-scoped span has to treat ``;`` and ``&`` as separators, and a regex
# cannot tell a separator from the identical character inside a quoted argument:
# ``env | sed 's/;/x/' | grep AWS_SECRET_ACCESS_KEY`` and
# ``env | grep -E 'a&b|AWS_SECRET'`` are ordinary credential dumps whose only
# unusual feature is a quoted separator, and a span that stops there fails OPEN.
# Guessing the other way costs an over-block instead: a ``set …`` earlier in the
# text makes any later ``… | grep AWS_`` a match. That is the
# residual, it is the safe direction, and it is the reason the gaps are not spans.
#
# What this rule does NOT cover, on purpose: a dump REDIRECTED to a file and read
# back with no pipe (``env > f; grep AWS_SECRET f``). Correlating the sink with the
# reader needs a backreference, which the RE2-style engine these built-ins are
# authored for does not have; and blocking only the ``grep`` spelling would be no
# control at all, since ``awk``, ``sed`` and a plain ``cat`` of the same file read
# it just as well and are equally unmatched. The output layer's
# ``redact_credentials`` (AKIA/ASIA plus high-entropy detection) is what stands
# between that shape and a chat surface.
_ENV_DUMP_GREP_AWS_PATTERN = (
    rf"(?<![\w-]){_ENV_DUMP_VERBS}(?!\w)"
    + r".*\|.*"
    + r"(?<![\w-])[a-z0-9]{0,5}grep(?!\w)"
    + r".*"
    + _AWS_TEXT_VAR_SELECTOR
)
_ENV_DUMP_AWK_SED_AWS_PATTERN = (
    rf"(?<![\w-]){_ENV_DUMP_VERBS}(?!\w)"
    + r".*\|.*"
    + r"(?<![\w-])(?:[gmn]?awk|g?sed|ssed)(?!\w)"
    + r".*"
    + _AWS_VAR_SELECTOR
)

# ``printenv NAME...`` prints the named variables' VALUES, so naming a
# secret-bearing variable is a credential read. Naming a non-secret one
# (``printenv AWS_REGION``) is not. Unlike ``grep``, ``printenv`` takes EXACT
# names, so a truncation (``printenv AWS_S``) prints nothing and is not denied --
# which is why this pattern uses the whole-word alternation and the piped form
# (``printenv | grep ...``) is ``_ENV_DUMP_GREP_AWS_PATTERN``'s job.
_PRINTENV_AWS_SECRET_PATTERN = r"(?<![\w-])printenv(?!\w).*AWS_" + _AWS_SECRET_VAR_NAMES

# netcat with a program to execute -- ``nc -e /bin/sh host port`` -- with ``nc``
# required to BEGIN a token. ``rsync -e ssh`` ENDS in exactly the letters
# ``nc -e``, so an unanchored substring refuses every rsync with a detached
# remote-shell flag (the ordinary rsync-over-ssh transfer), and every read-only
# command that merely quotes that phrase, as a reverse shell. The left boundary
# is two fixed-width lookbehinds. The first excludes a word character, ``.``
# or ``-`` directly before the verb (``rsync``, ``vnc``, ``dataset.nc``, a
# ``-nc`` flag). The second excludes the ``\w=`` assignment shape -- a word
# character then ``=`` -- directly before the verb (``X=nc``); a ``=`` alone at
# the start of a word is not excluded (``=nc``), and neither is ``:`` (the
# drive-relative ``C:nc``). ``/``
# (``/usr/bin/nc``, ``./nc``), ``\`` (an alias-bypass ``\nc``), whitespace
# (``sudo nc``, ``env X=1 nc``, ``busybox nc``), a separator (``;`` ``&&`` ``||``
# ``|``) or an opener (``(``, ``$(``, a backtick, a quote) leaves the command token
# whole, so every genuine invocation the bare substring refuses is refused here
# too. ``\s+`` rather than one space is how the always-on exfil gate spells the
# same command (``exfil._BASH_EXFIL_RES``); the whitespace-normalized pass-2 view
# matches the padded form either way. Nothing constrains what follows the flag:
# getopt accepts the program glued to it (``-e/bin/sh``, ``-esh``), so the row
# fires on ``-e`` followed by anything. ``ncat`` is the sibling row's spelling and
# deliberately not this one's -- each row governs exactly its own spelling so an
# operator's toggle means what it says, and ``ncat`` has an ``a`` where this row's
# whitespace is, so the two cannot both fire on one spelling.
_NETCAT_EXEC_PATTERN = r"(?<![\w.-])(?<!\w=)nc\s+-e"

# ``AWS_CONFIG_FILE`` / ``AWS_SHARED_CREDENTIALS_FILE`` hold a PATH, not a
# secret, so the global secret scrub leaves both in an agent child's environment (the AWS CLI
# and SDKs read them); ``acp.client._apply_pod_home_remap`` drops both for a pod child.
#
# Two rules are deliberately ABSENT here, and the reasoning is worth keeping
# because it generalizes to any future "deny the variable name" proposal: a
# shell dereference (``$NAME``, ``${NAME}``, ``%NAME%``, ``!NAME!``,
# ``$env:NAME``) and an inline-interpreter environment lookup
# (``os.environ['NAME']``).
#
# Such a rule is only reachable at all when something EXPORTS one of these
# names into an agent child pinned at the real home, which would make the name
# an alias for a path the sensitive-path keystone fences; because the matchers
# here work on command TEXT with no variable expansion, that alias would be
# reachable while the literal path is refused.
#
# Closing that retrieval one spelling at a time -- the shell sigils, then the
# interpreter lookup, then ``cp "$(printenv NAME)" x`` -- is the shape of a
# losing race: command substitution, ``eval``, indirect expansion
# (``v=NAME; cat "${!v}"``), and a two-line helper script are all still
# available, and no text matcher can see through them. The alias is denied at
# its source instead: the remap in ``acp.client._apply_pod_home_remap`` exports
# neither name. With nothing manufacturing the alias, such rules would guard
# only an operator who set the variable in their own environment -- their own
# named file, not an alias this codebase created -- at the cost of implying a
# completeness the pattern class cannot deliver. Partial coverage of an
# unbounded bypass space is worse than none, because it reads as a fence.
#
# That judgement holds across this whole catalog, so this note reads as
# precedent rather than as an exception: the twenty-seven
# sensitive-file-read rows are absent for the identical reason, so no path --
# named literally or through a variable -- is fenced at the text layer. The
# floor is
# ``redact_credentials`` on the output, ``is_sensitive_path`` on every resolved
# path a file tool opens (which anchors ``KIROCREW_OS_HOME`` as an alternate home
# root, so a pod's relocated credential tree is covered there), and the OS sandbox
# on the subprocess. ``_AWS_SECRET_VAR_NAMES`` above still denies retrieval of the
# variables that hold a SECRET rather than a path; that set is closed and
# enumerable, which is why a name-based rule is defensible there and not here.
