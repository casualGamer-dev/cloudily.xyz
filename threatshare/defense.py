# Local preemptive defense integration with firewall rule enforcement
import logging
import subprocess
import platform
import os
from typing import List, Dict, Optional
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# Containers and root services have no sudo; only prefix it for an unprivileged user.
SUDO = [] if getattr(os, "geteuid", lambda: 0)() == 0 else ["sudo"]

# Our own nftables table: one set holds every blocked address, so adding N addresses is one transaction and lookup stays O(1).
NFT_TABLE, NFT_SET = "cloudily", "blocklist"

class LocalDefense:
    def __init__(self, enable_firewall=True):
        """Initialize defense engine.
        
        Args:
            enable_firewall: If True, actually apply firewall rules. If False, log only.
        """
        self.active_rules: Dict[str, dict] = {}  # Track active rules by indicator
        self.enable_firewall = enable_firewall
        self.platform = platform.system()
        self.mitigations_log = os.getenv("MITIGATIONS_PATH", "./mitigations.log")
        
        # Linux firewall preference detection
        self.linux_firewall_backend = self._detect_linux_firewall()
        
        logger.info(f"LocalDefense initialized | platform={self.platform} | firewall={'ENABLED' if enable_firewall else 'DISABLED'}")
        if self.linux_firewall_backend:
            logger.info(f"  Linux backend detected: {self.linux_firewall_backend}")
        
        # Validate platform support
        if self.platform not in ["Windows", "Linux", "Darwin"]:
            logger.warning(f"Unknown platform: {self.platform} - firewall enforcement disabled")
            self.enable_firewall = False

    def _detect_linux_firewall(self) -> str:
        """Detect which Linux firewall tool is available.
        
        Returns:
            'nftables', 'iptables', or None
        """
        if self.platform != "Linux":
            return None
        
        # Check for nftables first (modern)
        try:
            result = subprocess.run(["which", "nft"], capture_output=True, timeout=2)
            if result.returncode == 0:
                # Verify nft is actually functional
                test = subprocess.run([*SUDO,"nft", "list", "tables"], 
                                    capture_output=True, timeout=2)
                if test.returncode == 0:
                    logger.debug("nftables available and functional")
                    return "nftables"
        except Exception as e:
            logger.debug(f"nftables check failed: {e}")
        
        # Fall back to iptables (legacy)
        try:
            result = subprocess.run(["which", "iptables"], capture_output=True, timeout=2)
            if result.returncode == 0:
                logger.debug("iptables available")
                return "iptables"
        except Exception as e:
            logger.debug(f"iptables check failed: {e}")
        
        logger.warning("No Linux firewall tool detected (nftables or iptables)")
        return None

    def apply_threat_indicators(self, indicators: List[str], threat_context: Optional[Dict] = None):
        """Apply defense rules for threat indicators.
        
        Args:
            indicators: List of threat indicators (IP addresses, CIDR blocks, etc.)
            threat_context: Additional context (attack_type, score, agent_id, etc.)
        """
        if not indicators:
            return
        
        threat_context = threat_context or {}
        attack_type = threat_context.get("attack_type", "unknown")
        score = threat_context.get("score", 0.0)
        agent_id = threat_context.get("agent_id", "unknown")
        
        new = []
        for indicator in dict.fromkeys(i.strip() for i in indicators):   # de-duplicated, order kept
            if not self._is_valid_ip_cidR(indicator):
                logger.warning(f"Invalid IP/CIDR indicator: {indicator}")
            elif indicator in self.active_rules:
                logger.debug(f"Rule already active for: {indicator}")
            else:
                new.append(indicator)
        if not new:
            return

        logger.info(f"Applying {len(new)} defense rules | attack={attack_type} | score={score:.2f} | agent={agent_id}")
        rule_ids = self._apply_batch(new) if self.enable_firewall else {i: None for i in new}
        for indicator in new:
            rule_id = rule_ids.get(indicator)
            if self.enable_firewall and rule_id is None:
                logger.error(f"Failed to create firewall rule for {indicator}")
                continue
            self.active_rules[indicator] = {
                "created": datetime.now(timezone.utc).isoformat(),
                "rule_id": rule_id,
                "attack_type": threat_context.get("attack_type"),
                "score": threat_context.get("score"),
                "agent_id": threat_context.get("agent_id")
            }
            self._log_mitigation(indicator, threat_context, rule_id)
            logger.info(f"✓ Firewall rule applied: {indicator} (rule_id: {rule_id})")

    def _apply_batch(self, indicators: List[str]) -> Dict[str, Optional[str]]:
        """indicator -> rule_id (None = failed). Linux applies the whole batch in one firewall transaction."""
        try:
            if self.platform == "Linux":
                if self.linux_firewall_backend == "nftables":
                    return self._nft_add(indicators)
                if self.linux_firewall_backend == "iptables":
                    return self._iptables_add(indicators)
                logger.error("No Linux firewall backend available")
                return {}
            apply = self._apply_windows_rule if self.platform == "Windows" else self._apply_macos_rule
            return {i: apply(i) for i in indicators}
        except Exception as e:
            logger.error(f"Error applying rules: {e}")
            return {}

    def _apply_windows_rule(self, ip_or_cidr: str) -> Optional[str]:
        """Apply Windows Firewall rule using netsh."""
        try:
            rule_name = f"SentinelAI_block_{ip_or_cidr.replace('/', '_')}"
            
            # Use netsh to add inbound block rule
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}",
                f"dir=in",
                f"action=block",
                f"remoteip={ip_or_cidr}",
                "enable=yes"
            ]
            
            # Note: This will fail on non-Windows systems, that's intentional
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                logger.debug(f"Windows rule created: {rule_name}")
                return rule_name
            else:
                logger.warning(f"netsh returned code {result.returncode}: {result.stderr[:100]}")
                return None
        
        except subprocess.TimeoutExpired:
            logger.error(f"Windows firewall command timed out for {ip_or_cidr}")
            return None
        except Exception as e:
            logger.error(f"Windows firewall error: {e}")
            return None

    def _run(self, cmd: List[str], stdin: str = None):
        return subprocess.run([*SUDO, *cmd], input=stdin, capture_output=True, text=True, timeout=30)

    def _nft_ready(self) -> bool:
        """Create our table, set and drop rule if they are not there yet (idempotent; safe on a machine with no ruleset)."""
        if getattr(self, "_nft_ok", False):
            return True
        setup = (f"add table ip {NFT_TABLE}\n"
                 f"add set ip {NFT_TABLE} {NFT_SET} {{ type ipv4_addr; flags interval; }}\n"
                 f"add chain ip {NFT_TABLE} input {{ type filter hook input priority -10; policy accept; }}\n")
        if self._run(["nft", "-f", "-"], setup).returncode != 0:
            return False
        if f"@{NFT_SET}" not in self._run(["nft", "list", "chain", "ip", NFT_TABLE, "input"]).stdout:
            if self._run(["nft", "add", "rule", "ip", NFT_TABLE, "input", "ip", "saddr", f"@{NFT_SET}", "drop"]).returncode != 0:
                return False
        self._nft_ok = True
        return True

    def _nft_add(self, ips: List[str]) -> Dict[str, Optional[str]]:
        """Add all addresses to the blocklist set in ONE nft transaction (a rejected batch retries one by one)."""
        try:
            if not self._nft_ready():
                logger.warning("could not set up the nftables blocklist")
                return {}
            r = self._run(["nft", "-f", "-"], f"add element ip {NFT_TABLE} {NFT_SET} {{ {', '.join(ips)} }}\n")
            if r.returncode != 0 and len(ips) > 1:
                logger.warning(f"nftables batch rejected ({r.stderr[:80].strip()}); retrying one by one")
                out = {}
                for ip in ips:
                    out.update(self._nft_add([ip]))
                return out
            if r.returncode != 0:
                logger.warning(f"nftables returned code {r.returncode}: {r.stderr[:100]}")
                return {}
            return {ip: f"nftables_set_{ip}" for ip in ips}
        except FileNotFoundError:
            logger.error("nft binary not found - install with: sudo apt-get install nftables")
        except subprocess.TimeoutExpired:
            logger.error("nftables command timed out")
        except Exception as e:
            logger.error(f"nftables error: {e}")
        return {}

    def _iptables_add(self, ips: List[str]) -> Dict[str, Optional[str]]:
        """iptables fallback: one iptables-restore --noflush call inserts every rule atomically."""
        try:
            script = "*filter\n" + "".join(f"-I INPUT -s {ip} -j DROP\n" for ip in ips) + "COMMIT\n"
            r = self._run(["iptables-restore", "--noflush"], script)
            if r.returncode != 0:
                logger.warning(f"iptables-restore returned code {r.returncode}: {r.stderr[:100]}")
                if "permission" in r.stderr.lower():
                    logger.error("iptables requires root - run the agent as root or with passwordless sudo")
                return {}
            return {ip: f"iptables_drop_{ip}" for ip in ips}
        except FileNotFoundError:
            logger.error("iptables-restore not found - install with: sudo apt-get install iptables")
        except subprocess.TimeoutExpired:
            logger.error("iptables command timed out")
        except Exception as e:
            logger.error(f"iptables error: {e}")
        return {}

    def _apply_macos_rule(self, ip_or_cidr: str) -> Optional[str]:
        """Apply macOS firewall rule using pfctl."""
        try:
            # macOS uses pfctl for packet filtering
            cmd = [*SUDO,"pfctl", "-t", "block_table", "-T", "add", ip_or_cidr]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                logger.debug(f"pfctl rule added for {ip_or_cidr}")
                return f"pfctl_block_{ip_or_cidr}"
            else:
                logger.warning(f"pfctl returned code {result.returncode}")
                return None
        
        except Exception as e:
            logger.error(f"macOS firewall error: {e}")
            return None

    def _log_mitigation(self, indicator: str, threat_context: Dict, rule_id: Optional[str]):
        """Log mitigation action to file."""
        try:
            timestamp = datetime.now(timezone.utc).isoformat()
            agent_id = threat_context.get("agent_id", "unknown")
            attack_type = threat_context.get("attack_type", "unknown")
            score = threat_context.get("score", 0.0)
            
            log_entry = f"{timestamp} {agent_id} BLOCK {indicator} attack_type={attack_type} score={score:.3f} rule_id={rule_id}\n"
            
            with open(self.mitigations_log, "a") as f:
                f.write(log_entry)
        
        except Exception as e:
            logger.error(f"Failed to log mitigation: {e}")

    def revoke_rule(self, indicator: str) -> bool:
        """Remove a previously applied firewall rule."""
        if indicator not in self.active_rules:
            logger.warning(f"No active rule found for {indicator}")
            return False
        
        rule_info = self.active_rules[indicator]
        rule_id = rule_info.get("rule_id")
        
        if not rule_id:
            logger.debug(f"No rule_id for {indicator} - skipping revocation")
            del self.active_rules[indicator]
            return True
        
        try:
            if not self.enable_firewall:
                del self.active_rules[indicator]
                return True
            
            if self.platform == "Windows":
                cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_id}"]
            elif self.platform == "Linux":
                # Detect which backend was used based on rule_id format
                if rule_id.startswith("nftables_set_"):
                    cmd = [*SUDO, "nft", "delete", "element", "ip", NFT_TABLE, NFT_SET, "{ " + rule_id[len("nftables_set_"):] + " }"]
                elif rule_id.startswith("iptables_drop_"):
                    ip_cidr = rule_id.replace("iptables_drop_", "")
                    cmd = [*SUDO,"iptables", "-D", "INPUT", "-s", ip_cidr, "-j", "DROP"]
                else:
                    logger.warning(f"Unknown rule format: {rule_id}")
                    return False
            elif self.platform == "Darwin":
                ip = rule_id.replace("pfctl_block_", "")
                cmd = [*SUDO,"pfctl", "-t", "block_table", "-T", "delete", ip]
            else:
                logger.warning(f"Unsupported platform for rule revocation: {self.platform}")
                return False
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                del self.active_rules[indicator]
                logger.info(f"✓ Rule revoked: {indicator}")
                return True
            elif "No such file or directory" in result.stderr or "does not exist" in result.stderr:   # already gone (firewall flushed)
                del self.active_rules[indicator]
                return True
            else:
                logger.warning(f"Failed to revoke rule: {result.stderr[:100]}")
                return False
        
        except Exception as e:
            logger.error(f"Error revoking rule: {e}")
            return False

    def get_active_rules(self) -> Dict[str, dict]:
        """Get all currently active defense rules."""
        return self.active_rules.copy()

    def clear_all_rules(self) -> int:
        """Remove all active firewall rules (use with caution)."""
        count = 0
        if self.enable_firewall and self.platform == "Linux" and self.linux_firewall_backend == "nftables":
            if self._run(["nft", "flush", "set", "ip", NFT_TABLE, NFT_SET]).returncode == 0:   # one call instead of one per address
                for indicator in [i for i, r in self.active_rules.items() if str(r.get("rule_id", "")).startswith("nftables_set_")]:
                    del self.active_rules[indicator]
                    count += 1
        for indicator in list(self.active_rules.keys()):
            if self.revoke_rule(indicator):
                count += 1
        
        logger.warning(f"Cleared {count} firewall rules")
        return count

    @staticmethod
    def _is_valid_ip_cidR(indicator: str) -> bool:
        """Validate IP address or CIDR notation."""
        import re
        
        # Simple validation: IP address (X.X.X.X) or CIDR (X.X.X.X/YY)
        ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$"
        
        if not re.match(ip_pattern, indicator):
            return False
        
        # Basic range validation
        parts = indicator.split("/")[0].split(".")
        try:
            for part in parts:
                if int(part) > 255:
                    return False
            return True
        except ValueError:
            return False
