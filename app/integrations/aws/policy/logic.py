"""Answers with more than yes and no.

`MAYBE` depends on the request (source address, MFA, time of day). `UNKNOWN` could not
be worked out: a policy was not readable or uses something this engine does not support.
"""

from enum import Enum
from typing import Iterable


class Answer(str, Enum):
    YES = "yes"
    MAYBE = "maybe"
    UNKNOWN = "unknown"
    NO = "no"


YES, MAYBE, UNKNOWN, NO = Answer.YES, Answer.MAYBE, Answer.UNKNOWN, Answer.NO


def every(answers: Iterable[Answer]) -> Answer:
    result = YES
    for answer in answers:
        if answer is NO:
            return NO
        if answer is UNKNOWN or (answer is MAYBE and result is YES):
            result = answer
    return result


def either(answers: Iterable[Answer]) -> Answer:
    result = NO
    for answer in answers:
        if answer is YES:
            return YES
        if answer is MAYBE or (answer is UNKNOWN and result is NO):
            result = answer
    return result


def negate(answer: Answer) -> Answer:
    return {YES: NO, NO: YES}.get(answer, answer)


def yes(value) -> Answer:
    return YES if value else NO
