from llmshield.proxy.upstream import MockUpstream


async def _collect_stream(agen) -> str:
    pieces = []
    async for piece in agen:
        pieces.append(piece)
    return "".join(pieces)


async def test_stream_reconstructs_the_same_reply_as_complete():
    upstream = MockUpstream()
    messages = [{"role": "user", "content": "What is the capital of France?"}]
    completion = upstream.complete(messages)
    expected = completion["choices"][0]["message"]["content"]

    full = await _collect_stream(upstream.stream(messages))
    assert full == expected


async def test_stream_yields_multiple_small_pieces_not_one_chunk():
    upstream = MockUpstream()
    messages = [{"role": "user", "content": "Tell me something reasonably long please"}]
    pieces = []
    async for piece in upstream.stream(messages, chunk_size=5):
        pieces.append(piece)
    assert len(pieces) > 1
    assert all(len(p) <= 5 for p in pieces)


async def test_stream_chunk_boundaries_do_not_respect_word_boundaries():
    upstream = MockUpstream()
    messages = [{"role": "user", "content": "hello world this is a test"}]
    pieces = []
    async for piece in upstream.stream(messages, chunk_size=3):
        pieces.append(piece)
    # with a fixed 3-char stride, at least one piece must land mid-word
    assert any(piece and not piece.endswith(" ") and piece.strip() for piece in pieces)
