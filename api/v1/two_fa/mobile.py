from webfluid.core.ext import security as s
from webfluid.extensions.security.models import User
from fastapi import Request, HTTPException

from ....schemas.v1 import MobileApproval, MobileDenial
from ....services import MobileService, ApprovalService
from ....utils.crypto import verify
from .common import mark_verified


def _sign_in(request: Request, user_id: int, verified: bool):
    request.session.clear()
    request.session["user_id"] = user_id
    if verified: mark_verified(request)
    return s.token_service.csrf_response(request)


async def _approval(request: Request) -> tuple[str, dict]:
    approval = request.session.get("mobile_approval")
    state = await ApprovalService.load(approval)
    if not state:
        request.session.pop("mobile_approval", None)
        raise HTTPException(status_code=401, detail="MOBILE_APPROVAL_EXPIRED")
    return approval, state


async def _pending(approval: str, user_id: int) -> dict:
    state = await ApprovalService.load(approval)
    if not state or state.get("state") != "pending" or state.get("user_id") != user_id \
            or state.get("delegated"):
        raise HTTPException(status_code=409, detail="MOBILE_APPROVAL_UNAVAILABLE")
    return state


async def _verify_device(user_id: int, message: str, signature: str):
    device = await MobileService.device(user_id)
    if not device or not verify(device.sig_pubkey, message, signature):
        raise HTTPException(status_code=401, detail="INVALID_SIGNATURE")


async def mobile_state(request: Request):
    approval = request.session.get("mobile_approval")
    if not approval: return { "pending": False }

    state = await ApprovalService.load(approval)
    if not state: return { "pending": True, "state": "expired" }

    response = {
        "pending": True,
        "state": state["state"],
        "number": state["number"],
        "fallback": state["fallback"],
        "delegated": bool(state.get("delegated")),
        "expires": ApprovalService.remaining(state)
    }
    if state.get("delegated"): response["approval"] = approval
    return response


async def complete_mobile(request: Request):
    approval, state = await _approval(request)
    if state["state"] == "pending":
        raise HTTPException(status_code=409, detail="MOBILE_APPROVAL_PENDING")
    if state["state"] != "approved":
        raise HTTPException(status_code=401, detail="MOBILE_APPROVAL_DENIED")

    state["state"] = "used"
    await ApprovalService.store(approval, state)
    return _sign_in(request, state["user_id"], True)


async def fallback_mobile(request: Request):
    approval, state = await _approval(request)
    if state["state"] not in ("pending", "approved"):
        raise HTTPException(status_code=401, detail="MOBILE_APPROVAL_DENIED")
    if not state["fallback"]:
        raise HTTPException(status_code=400, detail="TWO_FA_NOT_SETUP")

    state["state"] = "cancelled"
    await ApprovalService.store(approval, state)
    ApprovalService.push(state, approval)
    return _sign_in(request, state["user_id"], False)


async def cancel_mobile(request: Request):
    approval = request.session.get("mobile_approval")
    state = await ApprovalService.load(approval)
    if state and state["state"] == "pending":
        state["state"] = "cancelled"
        await ApprovalService.store(approval, state)
        ApprovalService.push(state, approval)

    request.session.clear()
    return { "status": "ok" }


async def pending_mobile(user: User = s.user_service.require_2fa):
    found = await ApprovalService.pending(user.id)
    if not found: return { "approval": None }

    approval, state = found
    return { "approval": approval, "expires": ApprovalService.remaining(state) }


async def approve_mobile(request: Request, approval: MobileApproval):
    state = await _pending(approval.approval, approval.user_id)
    await _verify_device(
        approval.user_id,
        ApprovalService.approve_message(approval.user_id, approval.approval, approval.number),
        approval.signature
    )

    if approval.number != state["number"]:
        state["attempts"] += 1
        if state["attempts"] >= ApprovalService.APPROVAL_ATTEMPTS:
            state["state"] = "denied"
            await ApprovalService.store(approval.approval, state)
            ApprovalService.push(state, approval.approval)
            raise HTTPException(status_code=409, detail="MOBILE_APPROVAL_DENIED")

        await ApprovalService.store(approval.approval, state)
        raise HTTPException(status_code=400, detail="WRONG_NUMBER")

    state["state"] = "approved"
    await ApprovalService.store(approval.approval, state)
    ApprovalService.push(state, approval.approval)
    return { "status": "ok" }


async def deny_mobile(request: Request, denial: MobileDenial):
    state = await _pending(denial.approval, denial.user_id)
    await _verify_device(
        denial.user_id,
        ApprovalService.deny_message(denial.user_id, denial.approval),
        denial.signature
    )

    state["state"] = "denied"
    await ApprovalService.store(denial.approval, state)
    ApprovalService.push(state, denial.approval)
    return { "status": "ok" }
