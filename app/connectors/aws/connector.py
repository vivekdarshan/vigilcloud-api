"""The AWS connector: opens a session and reads every supported resource."""

from collections.abc import Callable

from app.connectors.aws.discovery import discover
from app.connectors.aws.sessions import (
    AWS_ERRORS,
    PlatformAwsError,
    RoleAccessDenied,
    enabled_regions,
    error_code,
    scan_session,
)
from app.connectors.base import ConnectionLost, ConnectorError, ScanTarget
from app.scanning.progress import ProgressReporter
from app.scanning.types import Discovery


class AwsConnector:
    provider = "aws"

    def discover(
        self,
        target: ScanTarget,
        reporter: ProgressReporter,
        on_access: Callable[[], None],
    ) -> Discovery:
        if target.external_id is None:
            raise ConnectionLost("This connection has no external ID. Connect the account again.")
        try:
            session = scan_session(
                target.principal, target.external_id, target.session_name, on_access
            )
            actual = session.client("sts").get_caller_identity()["Account"]
            if actual != target.provider_account_id:
                raise ConnectionLost("The role now belongs to a different AWS account.")
            regions = enabled_regions(session)
            if target.regions is not None:
                regions = [r for r in target.regions if r in regions]
                if not regions:
                    raise ConnectorError(
                        "None of the selected regions are enabled in this account."
                    )
            return discover(session, target.provider_account_id, regions, reporter)
        except RoleAccessDenied as e:
            raise ConnectionLost(
                "AWS refused access to the role. It may have been deleted, or its trust policy"
                " may have changed."
            ) from e
        except PlatformAwsError as e:
            raise ConnectorError(
                "The scanner couldn't sign in to AWS. This isn't a problem with your account."
            ) from e
        except AWS_ERRORS as e:
            raise ConnectorError(f"AWS returned an error: {error_code(e)}.") from e
