from contextvars import ContextVar

actor = ContextVar("actor", default=(0, "system", ""))


def get_current_user_id():
    return actor.get()[0]
