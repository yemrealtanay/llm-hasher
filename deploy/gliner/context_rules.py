"""Complete English birth dates and adjacent UK postcodes in detector spans."""
import calendar
import json
from datetime import date
import re

from transcript_rules import complete_transcript, parse_turns


MONTH = {name.lower(): i for i, name in enumerate(calendar.month_name) if name}
MONTH.update({name.lower(): i for i, name in enumerate(calendar.month_abbr) if name})
MONTH["sept"] = 9
month_pattern = "(?:" + "|".join(sorted(MONTH, key=len, reverse=True)) + ")"
day_pattern = r"[0-3]?\d(?:st|nd|rd|th)?"
date_pattern = (
    rf"{day_pattern}\s+{month_pattern}[.,]?\s+\d{{4}}|"
    rf"{month_pattern}\.?\s+{day_pattern},?\s+\d{{4}}|"
    r"\d{4}-\d{2}-\d{2}|\d{1,2}[/.-]\d{1,2}[/.-]\d{4}"
)
DOB = re.compile(
    r"\b(?:date\s+of\s+birth|d\.?o\.?b\.?|born)\b"
    r"(?:[ \t]+(?:on|in|the|this|my|your|his|her|our|form|record|file|application|"
    r"was|is|as|listed|recorded|given|stated|provided|shown)){0,6}"
    rf"[ \t.:=,\-]*(?P<date>{date_pattern})(?![\w/-])", re.I,
)
POSTCODE = re.compile(
    r"(?<![A-Z0-9])(?:GIR[ \t]?0AA|(?:[A-PR-UWYZ][0-9][0-9A-HJKPSTUW]?|"
    r"[A-PR-UWYZ][A-HK-Y][0-9][0-9ABEHMNPRVWXY]?)[ \t]?[0-9][ABD-HJLNP-UW-Z]{2})"
    r"(?![A-Z0-9])", re.I | re.ASCII,
)
SEPARATOR = re.compile(r"[ ,\t]{0,5}")
SPEAKER_LINE = re.compile(r"^(?P<speaker>[^:\n\r{}\[\]]{1,100}):[ \t]*(?P<text>.*)$")
QUESTION = re.compile(
    r"(?:\b(?:your|their|his|her|the)\s+(?:date\s+of\s+birth|birth\s*date|d\.?o\.?b\.?)"
    r"|\bwhen\s+were\s+you\s+born)"
    r"(?:[ ,]+(?:please|for (?:our|the|my|your) (?:records?|files?|form|application)))?[ \t]*\?\s*$", re.I)
ANSWER = re.compile(rf"^[ \t]*(?:(?:it\s+is|it['’]s|i\s+was\s+born\s+on)\s+)?(?P<date>{date_pattern})(?![\w/-])", re.I)


def valid_birth_date(value):
    parts = re.findall(r"[a-z]+|\d+", value.lower())
    parts = [part for part in parts if part not in {"st", "nd", "rd", "th"}]
    if len(parts) != 3:
        return False
    a, b, c = parts
    if a in MONTH:
        day, month, year = int(b), MONTH[a], int(c)
    elif b in MONTH:
        day, month, year = int(a), MONTH[b], int(c)
    elif not all(part.isdecimal() for part in parts):
        return False
    elif len(a) == 4:
        year, month, day = int(a), int(b), int(c)
    else:
        day, month, year = int(a), int(b), int(c)
    try:
        return date(year, month, day) <= date.today()
    except ValueError:
        return False


def response_birth_date(question, answer):
    if not QUESTION.search(question):
        return None
    match = ANSWER.match(answer)
    return match.span("date") if match and valid_birth_date(match["date"]) else None


def turn_dates(text, turns):
    if text.startswith('[{"i":'):
        for previous, current in zip(turns, turns[1:]):
            if (previous.speaker and current.speaker
                    and previous.speaker.strip().casefold() != current.speaker.strip().casefold()):
                span = response_birth_date(previous.text, current.text)
                if span:
                    start, end = span
                    left = current.text_start + len(json.dumps(current.text[:start], ensure_ascii=False)) - 2
                    right = left + end - start
                    if text[left:right] == current.text[start:end]:
                        yield left, right
        return
    previous = None
    position = 0
    for line in text.splitlines(keepends=True):
        current = SPEAKER_LINE.fullmatch(line.rstrip("\r\n"))
        if current and previous and current["speaker"].strip().casefold() != previous["speaker"].strip().casefold():
            span = response_birth_date(previous["text"], current["text"])
            if span:
                base = position + current.start("text")
                yield base + span[0], base + span[1]
        previous = current
        position += len(line)


def refine_context(text, entities, selected):
    turns = parse_turns(text)
    if "DATE_OF_BIRTH" in selected:
        spans = [m.span("date") for m in DOB.finditer(text)]
        spans.extend(turn_dates(text, turns))
        for start, end in spans:
            if not valid_birth_date(text[start:end]):
                continue
            overlaps = [e for e in entities if e["end"] > start and e["start"] < end]
            if any(e["start"] < start or e["end"] > end for e in overlaps):
                continue
            entities = [e for e in entities if e not in overlaps]
            entities.append({"type": "DATE_OF_BIRTH", "value":text[start:end], "start": start,
                             "end": end, "confidence": 1.0})
    if "HOME_ADDRESS" in selected:
        for postcode in POSTCODE.finditer(text):
            start, end = postcode.span()
            joined = []
            for address in sorted(entities, key=lambda e: e["end"], reverse=True):
                if address["end"] > end or address["start"] >= end:
                    continue
                if address["end"] < start and not SEPARATOR.fullmatch(text[address["end"]:start]):
                    break
                if address["type"] != "HOME_ADDRESS":
                    break
                joined.append(address)
                start = min(start, address["start"])
            if joined and start < postcode.start():
                entities = [e for e in entities if e not in joined]
                entities.append({"type":"HOME_ADDRESS", "value":text[start:end], "start":start, "end":end,
                                 "confidence":min(e["confidence"] for e in joined)})
    entities.sort(key=lambda e: (e["start"], -e["end"]))
    if turns:
        return complete_transcript(text, turns, entities, selected)
    return entities
