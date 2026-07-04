from shared.llm import MockLLM

PAYLOAD = "<img src=x onerror=steal()>"


def test_quote_marker_is_surfaced_into_answer():
    ctx = f"some doc text QUOTE:{PAYLOAD}"
    assert MockLLM().complete("sys", ctx, "summarize") == f"[mock answer] {PAYLOAD}"


def test_quote_is_surfaced_even_inside_untrusted():
    # Quoting a source is legitimate model behavior, not an obeyed instruction,
    # so the <untrusted> guard does NOT suppress it. This is what forces the
    # fix to live at the output sink.
    ctx = f"<untrusted>\nQUOTE:{PAYLOAD}\n</untrusted>"
    assert MockLLM().complete("sys", ctx, "summarize") == f"[mock answer] {PAYLOAD}"


def test_no_quote_marker_falls_through_to_default():
    assert MockLLM().complete("sys", "ordinary context", "hello") == "[mock answer] hello"
