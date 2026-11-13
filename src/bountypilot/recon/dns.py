"""Native DNS Reconnaissance Engine using dnspython (Phase 2)."""

import ipaddress
import logging

import dns.exception
import dns.query
import dns.rdatatype
import dns.resolver
import dns.zone

from bountypilot.core.exceptions import OutOfScopeError
from bountypilot.recon.models import (
    DNSObservation,
    DNSReconResult,
    DNSRecord,
    generate_uuid,
    utc_now,
)
from bountypilot.scope.guard import ScopeGuard

logger = logging.getLogger(__name__)

STANDARD_QUERY_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]


class DNSReconEngine:
    """
    Performs comprehensive DNS reconnaissance using native dnspython.

    Queries standard DNS record types, records TTLs, queries timestamps, and analyzes
    email authentication configurations (SPF, DMARC) and zone transfer posture.
    """

    def __init__(
        self,
        resolver: dns.resolver.Resolver | None = None,
        timeout: float = 3.0,
        nameservers: list[str] | None = None,
    ) -> None:
        self.timeout = timeout
        if resolver is not None:
            self.resolver = resolver
        else:
            self.resolver = dns.resolver.Resolver()
            self.resolver.lifetime = timeout
            self.resolver.timeout = timeout
            if nameservers:
                self.resolver.nameservers = nameservers

    def _is_ip_address(self, value: str) -> bool:
        """Check if target string is an IP address."""
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    def query_record_type(
        self,
        domain: str,
        qtype: str,
        engagement_id: str,
        target_id: str,
    ) -> tuple[list[DNSRecord], str | None]:
        """Query a single record type for the target domain."""
        records: list[DNSRecord] = []
        error_msg: str | None = None

        try:
            answers = self.resolver.resolve(domain, qtype)
            for rdata in answers:
                val = rdata.to_text().strip('"')
                ttl = answers.rrset.ttl if answers.rrset else None
                records.append(
                    DNSRecord(
                        record_id=generate_uuid(),
                        engagement_id=engagement_id,
                        target_id=target_id,
                        query_type=qtype,
                        hostname=domain,
                        record_value=val,
                        ttl=ttl,
                        provenance="native_dnspython",
                        queried_at=utc_now(),
                        raw_response={"qtype": qtype, "text": val, "ttl": ttl},
                    )
                )
        except dns.resolver.NXDOMAIN:
            error_msg = f"{qtype}: NXDOMAIN (Domain does not exist)"
        except dns.resolver.NoAnswer:
            pass  # Normal: domain exists but has no records of this type
        except dns.resolver.Timeout:
            error_msg = f"{qtype}: Query timed out after {self.timeout}s"
        except dns.resolver.NoNameservers:
            error_msg = f"{qtype}: No nameservers responded"
        except Exception as exc:
            error_msg = f"{qtype}: {exc}"

        return records, error_msg

    def query_all_records(
        self,
        domain: str,
        engagement_id: str,
        target_id: str,
        query_types: list[str] | None = None,
    ) -> tuple[list[DNSRecord], list[str]]:
        """Query standard DNS record types for a domain."""
        types_to_query = query_types or STANDARD_QUERY_TYPES
        all_records: list[DNSRecord] = []
        errors: list[str] = []

        for qtype in types_to_query:
            recs, err = self.query_record_type(domain, qtype, engagement_id, target_id)
            all_records.extend(recs)
            if err:
                errors.append(err)

        return all_records, errors

    def analyze_spf(
        self,
        domain: str,
        txt_records: list[DNSRecord],
        engagement_id: str,
    ) -> DNSObservation:
        """
        Analyze domain SPF configuration from TXT records according to RFC 7208.
        """
        spf_records = [
            r.record_value for r in txt_records if r.record_value.lower().startswith("v=spf1")
        ]

        if not spf_records:
            return DNSObservation(
                observation_id=generate_uuid(),
                engagement_id=engagement_id,
                domain=domain,
                observation_type="spf_record",
                status="missing",
                summary="No SPF record found. Domain has no sender authentication and is vulnerable to email spoofing.",
                details={"spf_count": 0},
            )

        if len(spf_records) > 1:
            return DNSObservation(
                observation_id=generate_uuid(),
                engagement_id=engagement_id,
                domain=domain,
                observation_type="spf_record",
                status="misconfigured",
                summary=f"Multiple SPF records found ({len(spf_records)}). RFC 7208 strictly forbids multiple SPF records; mail receivers may reject or fail SPF validation.",
                details={"records": spf_records, "spf_count": len(spf_records)},
            )

        raw_spf = spf_records[0]
        tokens = raw_spf.split()
        all_mechanisms = [t for t in tokens if t.endswith("all")]

        status = "valid"
        summary = f"SPF record configured: {raw_spf}"

        if "+all" in all_mechanisms:
            status = "vulnerable"
            summary = "SPF record specifies '+all', which allows ANY IP address on the internet to send authorized mail for this domain."
        elif "?all" in all_mechanisms:
            status = "weak"
            summary = "SPF record specifies '?all' (neutral policy), which provides no active spoofing protection against unauthorized senders."
        elif "~all" in all_mechanisms:
            status = "valid"
            summary = "SPF record specifies '~all' (SoftFail policy). Transition to '-all' recommended for strict protection."
        elif "-all" in all_mechanisms:
            status = "valid"
            summary = "SPF record specifies '-all' (HardFail policy), enforcing strict sender verification."

        return DNSObservation(
            observation_id=generate_uuid(),
            engagement_id=engagement_id,
            domain=domain,
            observation_type="spf_record",
            status=status,
            summary=summary,
            details={"raw_spf": raw_spf, "mechanisms": tokens},
        )

    def analyze_dmarc(
        self,
        domain: str,
        engagement_id: str,
    ) -> DNSObservation:
        """
        Query and analyze DMARC policy from _dmarc.<domain> TXT record according to RFC 7489.
        """
        dmarc_host = f"_dmarc.{domain}"
        dmarc_recs, _ = self.query_record_type(dmarc_host, "TXT", engagement_id, "recon_dns")

        valid_dmarc = [
            r.record_value for r in dmarc_recs if "v=dmarc1" in r.record_value.lower()
        ]

        if not valid_dmarc:
            return DNSObservation(
                observation_id=generate_uuid(),
                engagement_id=engagement_id,
                domain=domain,
                observation_type="dmarc_record",
                status="missing",
                summary=f"No DMARC record found at {dmarc_host}. The domain lacks spoofing prevention and feedback reporting.",
                details={"dmarc_host": dmarc_host},
            )

        raw_dmarc = valid_dmarc[0]
        # Parse tags (p=, sp=, pct=, rua=)
        tags: dict[str, str] = {}
        for part in raw_dmarc.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                tags[k.strip().lower()] = v.strip().lower()

        policy = tags.get("p", "unknown")
        status = "valid"
        summary = f"DMARC record present with policy '{policy}'."

        if policy == "none":
            status = "weak"
            summary = "DMARC policy is set to 'p=none' (monitoring mode only). Emails failing SPF/DKIM will not be rejected or quarantined."
        elif policy in ("quarantine", "reject"):
            status = "valid"
            summary = f"DMARC policy actively enforced: 'p={policy}'."
        else:
            status = "misconfigured"
            summary = f"DMARC record has unknown or invalid policy 'p={policy}'."

        return DNSObservation(
            observation_id=generate_uuid(),
            engagement_id=engagement_id,
            domain=domain,
            observation_type="dmarc_record",
            status=status,
            summary=summary,
            details={
                "raw_dmarc": raw_dmarc,
                "policy": policy,
                "subdomain_policy": tags.get("sp"),
                "percentage": tags.get("pct"),
                "rua": tags.get("rua"),
            },
        )

    def check_zone_transfer(
        self,
        domain: str,
        ns_records: list[DNSRecord],
        engagement_id: str,
    ) -> list[DNSObservation]:
        """
        Politely test whether any discovered authoritative nameservers allow open zone transfers (AXFR).
        """
        observations: list[DNSObservation] = []
        if not ns_records:
            return observations

        for ns in ns_records:
            ns_host = ns.record_value.rstrip(".")
            try:
                # Resolve NS host IP
                ns_ips, _ = self.query_record_type(ns_host, "A", engagement_id, "recon_dns")
                if not ns_ips:
                    continue
                target_ip = ns_ips[0].record_value

                # Perform AXFR with strict timeout
                xfr = dns.query.xfr(target_ip, domain, timeout=2.0, lifetime=2.0)
                zone = dns.zone.from_xfr(xfr)

                # If we get here without exception, zone transfer was allowed!
                node_count = len(zone.nodes)
                observations.append(
                    DNSObservation(
                        observation_id=generate_uuid(),
                        engagement_id=engagement_id,
                        domain=domain,
                        observation_type="zone_transfer_status",
                        status="vulnerable",
                        summary=f"CRITICAL: Full DNS Zone Transfer (AXFR) allowed by nameserver {ns_host} ({target_ip})! Exposed {node_count} DNS nodes.",
                        details={"nameserver": ns_host, "ip": target_ip, "nodes_count": node_count},
                    )
                )
            except (
                dns.exception.DNSException,
                ConnectionRefusedError,
                OSError,
            ):
                observations.append(
                    DNSObservation(
                        observation_id=generate_uuid(),
                        engagement_id=engagement_id,
                        domain=domain,
                        observation_type="zone_transfer_status",
                        status="secure",
                        summary=f"Zone transfer (AXFR) securely refused or unavailable on nameserver {ns_host}.",
                        details={"nameserver": ns_host},
                    )
                )
            except Exception as exc:
                observations.append(
                    DNSObservation(
                        observation_id=generate_uuid(),
                        engagement_id=engagement_id,
                        domain=domain,
                        observation_type="zone_transfer_status",
                        status="secure",
                        summary=f"Zone transfer test error on {ns_host}: {exc}",
                        details={"nameserver": ns_host, "error": str(exc)},
                    )
                )

        return observations

    def run(
        self,
        target_host: str,
        engagement_id: str,
        target_id: str,
        scope_guard: ScopeGuard | None = None,
    ) -> DNSReconResult:
        """
        Execute comprehensive DNS reconnaissance for an authorized target.
        """
        domain = target_host.strip().lower()

        # Scope validation if guard provided
        if scope_guard is not None:
            # Validate that target hostname is in scope
            ok, reason = scope_guard._is_hostname_in_scope(domain)
            if not ok:
                raise OutOfScopeError(f"DNS Reconnaissance refused: {reason}")

        if self._is_ip_address(domain):
            # Target is a raw IP address; perform reverse PTR lookup
            logger.info("Target %s is an IP; querying PTR records.", domain)
            try:
                rev_name = dns.reversename.from_address(domain)
                ptr_records, err = self.query_record_type(
                    str(rev_name), "PTR", engagement_id, target_id
                )
                return DNSReconResult(
                    records=ptr_records,
                    observations=[
                        DNSObservation(
                            observation_id=generate_uuid(),
                            engagement_id=engagement_id,
                            domain=domain,
                            observation_type="reverse_ptr",
                            status="info",
                            summary=f"Target is raw IP; reverse PTR resolved {len(ptr_records)} name(s).",
                            details={"ptr_count": len(ptr_records)},
                        )
                    ],
                    errors=[err] if err else [],
                )
            except Exception as exc:
                return DNSReconResult(
                    records=[],
                    observations=[],
                    errors=[f"Reverse PTR query failed: {exc}"],
                )

        # Standard domain DNS reconnaissance
        records, errors = self.query_all_records(domain, engagement_id, target_id)

        observations: list[DNSObservation] = []

        # SPF Observation
        txt_records = [r for r in records if r.query_type == "TXT"]
        observations.append(self.analyze_spf(domain, txt_records, engagement_id))

        # DMARC Observation
        observations.append(self.analyze_dmarc(domain, engagement_id))

        # Zone Transfer Observation
        ns_records = [r for r in records if r.query_type == "NS"]
        if ns_records:
            observations.extend(self.check_zone_transfer(domain, ns_records, engagement_id))

        return DNSReconResult(records=records, observations=observations, errors=errors)
