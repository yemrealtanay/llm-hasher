"""Complete speaker labels and repeated PII within one compact JSON transcript."""

import json
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Turn:
    speaker: str | None
    text: str
    speaker_start: int
    speaker_end: int
    text_start: int
    text_end: int


def parse_turns(source):
    """Accept only compact, sequential i/speaker/text rows. Offsets refer to the encoded input."""
    if not source.startswith('[{"i":'):
        return []
    try:
        rows = json.loads(source)
    except (ValueError, RecursionError):
        return []
    turns = []
    pos = 1
    for index, row in enumerate(rows):
        if (not isinstance(row, dict) or list(row) != ["i", "speaker", "text"]
                or type(row["i"]) is not int or row["i"] != index
                or not isinstance(row["text"], str)
                or row["speaker"] is not None and not isinstance(row["speaker"], str)):
            return []
        serialized = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
        if not source.startswith(serialized, pos):
            return []
        end = pos + len(serialized)
        key_end = pos + len('{"i":' + str(index) + ',"speaker":')
        value_end = key_end + len(json.dumps(row["speaker"], ensure_ascii=False))
        speaker_end = key_end + 1 if row["speaker"] is None else value_end - 1
        turns.append(Turn(row["speaker"], row["text"], key_end + 1, speaker_end,
                          value_end + len(',"text":"'), end - 2))
        if source[end:end + 1] != ("]" if index == len(rows) - 1 else ","):
            return []
        pos = end + 1
    return turns if pos == len(source) else []


# Never consume escapes or the blank ranges reserved by Go for phones and emails.
GAP = re.compile(r'\\(?:u[\da-fA-F]{4}|.)| {2,}')
WORD = re.compile(r"\w+(?:[-'’]\w+)*")
NAME_CUE = re.compile(
    r"\b(?:hi|hello|hey|thanks|thank you|bye|morning|afternoon|evening|dear|"
    r"i['’]m|it['’]s|this is|my name is|ask for|speak to|mr|mrs|ms|dr|miss)[,. ]+$",
    re.I,
)
GENERIC_LABELS = {"caller", "agent", "customer", "client", "speaker", "unknown", "participant"}
ROLES = GENERIC_LABELS | set("external internal user contact tenant landlord private mobile phone "
                             "office anonymous withheld".split())
AMBIGUOUS = set("will may mark bill dawn hope rose grace joy april june summer autumn pat "
                "park green brown white black king young west east north south best hall "
                "wood house street lane road close church day way long short price little "
                "grant read cash call home page miles chase".split())
FILLERS = set("a an and as at by for if in is it mr mrs ms of on or the to with i you we "
              "no yes yeah ok okay right hello hi hey thanks great oh so just all good "
              "speaking calling here again back now bye please".split())
SKIP_NAME = FILLERS | ROLES
STREET_TYPES = set("road street lane avenue close grove court way terrace gardens drive crescent".split())
MODAL = re.compile(r" +(?:i|we|he|she|they|it|you)\b", re.I)
LEADING_PREPOSITION = re.compile(r"^(?:to|at|in|from|on) +", re.I)


def parts(source, start, end):
    for br in GAP.finditer(source, start, end):
        if br.start() > start:
            yield start, br.start()
        start = br.end()
    if start < end:
        yield start, end


def normalize(value):
    return value.casefold().replace("’", "'")


def name_word(word):
    return (len(word) >= 2 and word[0].isalpha()
            and all(c.isalpha() or c in "-'’" for c in word)
            and normalize(word) not in SKIP_NAME)


def add_speaker(value, phrases):
    words = [w for w in WORD.findall(value) if normalize(w) not in SKIP_NAME]
    if not words or len(words) > 6:
        return
    if len(words) > 1 and all(name_word(w) for w in words):
        phrases[normalize(" ".join(words))] = "PERSON_NAME"
    for word in (words[0], words[-1]):
        if name_word(word):
            phrases[normalize(word)] = "PERSON_NAME"


def add_detection(entity, phrases):
    kind = entity["type"]
    value = entity["value"].strip(" ,.;:!?")
    if not value or len(value) > 160 or GAP.search(value):
        return
    if kind == "HOME_ADDRESS":
        value = LEADING_PREPOSITION.sub("", value)
    if kind == "PERSON_NAME" and normalize(value).endswith("'s"):
        value = value[:-2]
    words = WORD.findall(value)
    if not words or len(words) > 12:
        return
    if kind == "PERSON_NAME":
        if not all(name_word(w) for w in words) or not value[0].isupper():
            return
    elif kind == "HOME_ADDRESS":
        # A bare house number or generic street suffix is not a reliable seed.
        if len(words) < 2 or not any(w[0].isupper() and len(w) > 1 for w in words):
            return
    elif kind in {"DATE_OF_BIRTH", "NATIONAL_ID", "PASSPORT"}:
        if len(value) < 6 or not any(c.isdigit() for c in value):
            return
    else:
        return
    phrases.setdefault(normalize(value), kind)
    # A named road can recur without the house number. Never index the number alone.
    if (kind == "HOME_ADDRESS" and len(words) >= 3 and words[0].isdigit()
            and words[1][0].isupper() and words[-1].lower() in STREET_TYPES):
        phrases.setdefault(normalize(" ".join(words[1:])), kind)


def repeated_spans(source, start, end, phrases, heads, speaker_names):
    words = list(WORD.finditer(source, start, end))
    for index, first in enumerate(words):
        left = first.start()
        head = normalize(first[0]).removesuffix("'s")
        if head not in heads:
            continue
        # Bound lookahead independently of the number of people in the transcript.
        for length in heads[head]:
            if index + length > len(words):
                continue
            last = words[index + length - 1]
            right = last.end()
            if right - left > 160:
                continue
            value = normalize(source[left:right])
            if value.endswith("'s"):
                value = value[:-2]
                right -= 2
            kind = phrases.get(value)
            if not kind:
                continue
            if kind == "PERSON_NAME" and first is last:
                cue = NAME_CUE.search(source[max(start, left - 32):left])
                if value in AMBIGUOUS:
                    if not cue or not first[0][0].isupper() or MODAL.match(source, right, end):
                        continue
                elif not first[0][0].isupper() and not (cue and value in speaker_names):
                    continue
                # Transcription may spell a surname differently than the display label.
                if cue and value in speaker_names and index + 2 < len(words):
                    surname, following = words[index + 1:index + 3]
                    if (surname[0].istitle() and name_word(surname[0])
                            and following[0].lower() == "from"
                            and source[right:surname.start()] == " "):
                        right = surname.end()
            yield {"type": kind, "value": source[left:right], "start": left,
                   "end": right, "confidence": 1.0}
            break


def complete_transcript(source, turns, entities, selected):
    """Use original predictions as seeds once. No cross-document or recursive propagation."""
    candidates, speech = [], []
    phrases = {}
    for turn in turns:
        # Keep standalone role labels readable for speaker attribution.
        if (turn.speaker and "PERSON_NAME" in selected
                and normalize(turn.speaker.strip()) not in GENERIC_LABELS):
            for a, b in parts(source, turn.speaker_start, turn.speaker_end):
                value = source[a:b].strip()
                if not any(c.isalnum() for c in value):
                    continue
                left = source.index(value, a, b)
                candidates.append({"type": "PERSON_NAME", "value": value, "start": left,
                                   "end": left + len(value), "confidence": 1.0})
                add_speaker(value, phrases)
        elif turn.speaker and "PERSON_NAME" not in selected:
            # Keep other selected entity types when name masking is disabled.
            speech.extend(parts(source, turn.speaker_start, turn.speaker_end))
        speech.extend(parts(source, turn.text_start, turn.text_end))

    # Trim predictions to real field contents. A model span crossing an escaped
    # quotation or a pre-masked phone must not join two separate speaker masks.
    speaker_names = set(phrases)
    pos = 0
    for left, right in speech:
        while pos < len(entities) and entities[pos]["end"] <= left:
            pos += 1
        for j in range(pos, len(entities)):
            item = entities[j]
            if item["start"] >= right:
                break
            start, end = max(left, item["start"]), min(right, item["end"])
            if start != item["start"] or end != item["end"]:
                value = source[start:end].strip()
                if not value:
                    continue
                start = source.index(value, start, end)
                item = {**item, "start": start, "end": start + len(value), "value": value}
            candidates.append(item)
            add_detection(item, phrases)

    lengths = {}
    for phrase in phrases:
        words = WORD.findall(phrase)
        lengths.setdefault(words[0], set()).add(len(words))
    heads = {word: sorted(sizes, reverse=True) for word, sizes in lengths.items()}
    for start, end in speech:
        candidates.extend(repeated_spans(source, start, end, phrases, heads, speaker_names))

    # The Go hasher keeps the first overlapping interval. Resolve overlaps here
    # so a shorter prediction cannot expose the tail of a longer match.
    result = []
    for item in sorted(candidates, key=lambda e: (e["start"], -e["end"])):
        if not result or result[-1]["end"] <= item["start"]:
            result.append(item)
        elif item["end"] > result[-1]["end"]:
            left = result[-1]["start"]
            result[-1] = {**result[-1], "end": item["end"], "value": source[left:item["end"]]}
    return result
