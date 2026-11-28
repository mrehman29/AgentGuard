"""Ending a child process of the application's event loop."""

import asyncio
from contextlib import suppress


async def close_process(process: asyncio.subprocess.Process, wait_sec: float) -> None:
    """Kill the process if it still runs and close its pipes; harmless if it has ended.

    Leaves no open transport, which would otherwise be closed by the garbage
    collector, possibly after its event loop. That holds even if a child of the
    process still has the pipes.
    """
    if process.returncode is None:
        with suppress(ProcessLookupError):
            process.kill()
    try:
        with suppress(TimeoutError):
            await asyncio.wait_for(process.wait(), wait_sec)
    finally:
        if process.stdin and process.stdin.transport.get_write_buffer_size():
            process.stdin.transport.abort()  # close() would wait for a reader
        # asyncio.subprocess.Process has no public way to do this.
        process._transport.close()
    await asyncio.sleep(0)  # the pipes report their loss on the next loop pass
