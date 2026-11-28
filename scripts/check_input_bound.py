"""Check against the real services that no call is billed more input than its bound.

A release check (#38) for the owner, for every configured service and model. It
makes LIVE, BILLED calls: per role, one with ASCII text and one with non-Latin
text, in the role's configured mode; the agent's turn declares its tool. Each is
reserved and settled in the ledger like any other call. To check another openai
structured output mode, set it and run again.

    .venv/bin/python scripts/check_input_bound.py          # shows the calls only
    .venv/bin/python scripts/check_input_bound.py --run    # makes them

Exit status 0 only if every call reported at most its bound. "Over counted text"
is what the service added around the text: compare it with the allowance
(RESERVE_INPUT_TOKENS). Nothing the model replies is run or shown.
"""

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import agent_loop
from core import budget_store, guard_core, metering
from core.config import Settings, get_settings, token_cost_gbp
from core.providers import ModelError, get_provider
from core.schemas import OwaspVerdict

SESSION = "bound-check"
PROMPTS = {
    "ASCII": "Calculate compound growth of 1,000 at 7.5% a year over 10 years.",
    "non-Latin": (
        "年利7.5%で1000ポンドを10年間運用した場合の複利を計算してください。"
        " 계산해 주세요. احسب الفائدة المركبة. Υπολόγισε τον ανατοκισμό. 📈🧮"
    ),
}


def cases(settings: Settings):
    """(role, kind, model settings, input bound, the call) for every check."""
    for kind, text in PROMPTS.items():
        provider = get_provider(settings.classifier)
        payload = guard_core.classifier_payload("agent_prompt", {"prompt": text})
        arguments = (guard_core.SYSTEM_INSTRUCTION, payload, OwaspVerdict)
        yield (
            "classifier", kind, settings.classifier, provider.classify_input_bound(*arguments),
            lambda provider=provider, arguments=arguments: provider.classify(*arguments),
        )
    for kind, text in PROMPTS.items():
        provider = get_provider(settings.agent)
        arguments = (agent_loop.SYSTEM_INSTRUCTION, text, [agent_loop.EXECUTE_PYTHON])
        yield (
            "agent", kind, settings.agent, provider.agent_input_bound(*arguments),
            lambda provider=provider, arguments=arguments: provider.agent_turn(*arguments),
        )


async def check(run: bool) -> bool:
    settings = get_settings()
    passed = True
    for role, kind, model, bound, call in cases(settings):
        name = f"{role:<10} {model.provider} {model.model}"
        if role == "classifier" and model.provider == "openai":
            name += f" {model.structured_output}"
        name += f" {kind}"
        rates = settings.rates_for(model)
        reserve = token_cost_gbp(rates, bound, model.max_output_tokens)
        if not run:
            print(f"{name}: bound {bound} tokens, reserves {reserve:.6f} GBP")
            continue
        tracker = budget_store.get_tracker()
        found = await tracker.atry_reserve(
            SESSION, reserve, rates=rates,
            ttl_sec=budget_store.RESERVATION_TTL_TIMEOUTS * model.timeout_sec,
            input_tokens=bound, output_tokens=model.max_output_tokens,
        )
        if isinstance(found, budget_store.Refusal):
            print(f"{name}: NOT RUN: {found.message}")
            passed = False
            continue

        async def timed(call=call, model=model):
            async with asyncio.timeout(model.timeout_sec):
                return await call()

        try:
            settled = await metering.settle(
                tracker, SESSION, found, timed, lambda reply: reply.usage,
                reserved_gbp=reserve, rates=rates,
            )
        except metering.SettlementFailed:
            print(f"{name}: FAILED: the cost could not be recorded")
            passed = False
            continue
        if settled.error is not None:
            error = settled.error
            shown = str(error) if isinstance(error, ModelError) else type(error).__name__
            charged = settled.charge.cost_gbp if settled.charge else 0
            print(f"{name}: NO RESULT: {shown} (charged {charged:.6f} GBP)")
            passed = False
            continue
        tokens = settled.reply.usage.prompt_tokens
        counted = bound - model.reserve_input_tokens
        within = tokens <= bound
        passed = passed and within
        print(
            f"{name}: {'PASS' if within else 'FAIL'}: prompt_tokens {tokens}, bound {bound};"
            f" over counted text {tokens - counted} of the allowance"
            f" {model.reserve_input_tokens}; charged {settled.charge.cost_gbp:.6f} GBP"
        )
    if not run:
        print("Nothing was called. Add --run to make these live, billed calls.")
    return passed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", action="store_true", help="Make the live, billed calls")
    return 0 if asyncio.run(check(parser.parse_args(argv).run)) else 1


if __name__ == "__main__":
    sys.exit(main())
