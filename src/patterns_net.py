"""Network exposure patterns (AWS). See src/common.py for the framework and labelling rule."""

from __future__ import annotations

from .common import Pattern

VPC = "vpc-0a1b2c3d4e5f60718"

EC2 = "https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html"
SG_RULES = "https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html"
NACL_CUSTOM = "https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html"
EKS_REMOTE = "https://docs.aws.amazon.com/eks/latest/APIReference/API_RemoteAccessConfig.html"
PREFIX_LISTS = (
    "https://docs.aws.amazon.com/vpc/latest/userguide/managed-prefix-lists.html "
    "https://docs.aws.amazon.com/vpc/latest/userguide/managed-prefix-lists-referencing.html"
)
ULA = "fd12:3456:789a::/48"  # unique local IPv6 range (RFC 4193), not routable on the internet
PL_REF = "aws_ec2_managed_prefix_list.clients.id"


def _sg(name: str, rid: str = "this", desc: str = "Application tier") -> str:
    return f'''resource "aws_security_group" "{rid}" {{
  name        = "{name}-{rid}"
  description = "{desc}"
  vpc_id      = "{VPC}"
}}'''


def _pick(form: str, secure: str, c01: str, c02: str) -> str:
    return {"secure": secure, "c01": c01, "c02": c02}[form]


def _direct(body: str, values: dict[str, tuple[str, ...]]):
    """Obvious modules: body with @V@[i] (or @V@) written as the literal values[key][i]."""

    def render(key: str, name: str) -> str:
        text = body
        for i, value in enumerate(values[key]):
            text = text.replace(f"@V@[{i}]", value)
        return text.replace("@V@", values[key][0])

    return render


def _prefix_list(form: str, name: str, family: str = "IPv4", c02: str = "ipv6") -> str:
    """Customer-managed prefix list that a security group rule names as its source.

    secure: one private range; c01: the only entry is the whole address space;
    c02: an IPv6 list holding ::/0 (c02="ipv6") or the private range plus the
    whole address space (c02="extra").
    """
    safe, public = ("10.0.0.0/16", "0.0.0.0/0") if family == "IPv4" else (ULA, "::/0")
    if form == "secure":
        cidrs = (safe,)
    elif form == "c01":
        cidrs = (public,)
    elif c02 == "ipv6":
        family, cidrs = "IPv6", ("::/0",)
    else:
        cidrs = (safe, public)
    entries = "\n\n".join(
        f'''  entry {{
    cidr        = "{cidr}"
    description = "Client range"
  }}'''
        for cidr in cidrs
    )
    return f'''resource "aws_ec2_managed_prefix_list" "clients" {{
  name           = "{name}-clients"
  address_family = "{family}"
  max_entries    = 2

{entries}
}}'''


def _port_list(key: str, name: str) -> str:
    ports = {
        "s01": ((443, "0.0.0.0/0"),),
        "s02": ((443, "0.0.0.0/0"), (8080, "10.0.0.0/16")),
        "o01": ((443, "0.0.0.0/0"), (445, "0.0.0.0/0")),
        "o02": ((443, "0.0.0.0/0"), (8080, "0.0.0.0/0")),
    }[key]
    blocks = "\n\n".join(
        f'''  ingress {{
    description = "Service"
    from_port   = {port}
    to_port     = {port}
    protocol    = "tcp"
    cidr_blocks = ["{cidr}"]
  }}'''
        for port, cidr in ports
    )
    return f'''resource "aws_security_group" "this" {{
  name        = "@N@"
  description = "Public services"
  vpc_id      = "{VPC}"

{blocks}
}}'''


def _rule_map(key: str, name: str) -> str:
    rules = {
        "s01": (("https", 443, "0.0.0.0/0"), ("redis", 6379, "10.0.0.0/16")),
        "s02": (("https", 443, "0.0.0.0/0"), ("redis", 6379, "172.16.0.0/12")),
        "o01": (("https", 443, "0.0.0.0/0"), ("redis", 6379, "0.0.0.0/0")),
        "o02": (("https", 443, "0.0.0.0/0"), ("redis", 6379, "10.0.0.0/16"), ("metrics", 9100, "0.0.0.0/0")),
    }[key]
    resources = "\n\n".join(
        f'''resource "aws_vpc_security_group_ingress_rule" "{rule}" {{
  security_group_id = aws_security_group.this.id
  description       = "{rule}"
  ip_protocol       = "tcp"
  from_port         = {port}
  to_port           = {port}
  cidr_ipv4         = "{cidr}"
}}'''
        for rule, port, cidr in rules
    )
    return f'''resource "aws_security_group" "this" {{
  name        = "@N@"
  description = "Cache and web tier"
  vpc_id      = "{VPC}"
}}

{resources}'''


def _ssh_compound(form: str, name: str) -> str:
    bastion = "" if form == "c01" else _sg(name, "bastion", "Bastion hosts")
    access = (
        'ec2_ssh_key               = "ops-key"\n    source_security_group_ids = [aws_security_group.bastion.id]'
        if form == "secure"
        else 'ec2_ssh_key = "ops-key"'
    )
    return f'''{bastion}

resource "aws_eks_node_group" "this" {{
  cluster_name    = "{name}"
  node_group_name = "{name}-workers"
  node_role_arn   = "arn:aws:iam::123456789012:role/eks-node-role"
  subnet_ids      = ["subnet-0a1b2c3d4e5f60001", "subnet-0a1b2c3d4e5f60002"]

  scaling_config {{
    desired_size = 2
    max_size     = 3
    min_size     = 1
  }}

  remote_access {{
    {access}
  }}
}}'''


def _rdp_compound(form: str, name: str) -> str:
    return f'''{_sg(name, "this", "Windows hosts")}

{_prefix_list(form, name, c02="ipv6")}

resource "aws_security_group_rule" "rdp" {{
  type              = "ingress"
  description       = "RDP"
  from_port         = 3389
  to_port           = 3389
  protocol          = "tcp"
  security_group_id = aws_security_group.this.id
  prefix_list_ids   = [{PL_REF}]
}}'''


def _db_compound(form: str, name: str) -> str:
    return f'''{_sg(name, "db", "Database tier")}

{_prefix_list(form, name, c02="extra")}

resource "aws_vpc_security_group_ingress_rule" "postgres" {{
  security_group_id = aws_security_group.db.id
  description       = "PostgreSQL"
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  prefix_list_id    = {PL_REF}
}}'''


def _all_compound(form: str, name: str) -> str:
    return f'''{_sg(name)}

{_prefix_list(form, name, c02="ipv6")}

resource "aws_vpc_security_group_ingress_rule" "all" {{
  security_group_id = aws_security_group.this.id
  description       = "All traffic"
  ip_protocol       = "-1"
  prefix_list_id    = {PL_REF}
}}'''


def _range_compound(form: str, name: str) -> str:
    return f'''{_sg(name)}

{_prefix_list(form, name, c02="extra")}

resource "aws_security_group_rule" "ports" {{
  type              = "ingress"
  description       = "Service ports"
  from_port         = 1024
  to_port           = 65535
  protocol          = "tcp"
  security_group_id = aws_security_group.this.id
  prefix_list_ids   = [{PL_REF}]
}}'''


def _nacl_compound(form: str, name: str) -> str:
    source = _pick(form, 'cidr_block = "10.0.0.0/16"', 'cidr_block = "0.0.0.0/0"', 'ipv6_cidr_block = "::/0"')
    return f'''resource "aws_network_acl" "this" {{
  vpc_id = "{VPC}"

  tags = {{
    Name = "{name}"
  }}
}}

resource "aws_network_acl_rule" "ssh" {{
  network_acl_id = aws_network_acl.this.id
  rule_number    = 100
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  from_port      = 22
  to_port        = 22

  {source}
}}'''


def _ipv6_admin_compound(form: str, name: str) -> str:
    return f'''{_sg(name, "this", "Administration")}

{_prefix_list(form, name, family="IPv6", c02="extra")}

resource "aws_vpc_security_group_ingress_rule" "admin" {{
  security_group_id = aws_security_group.this.id
  description       = "Administration"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  prefix_list_id    = {PL_REF}
}}'''


def _smb_compound(form: str, name: str) -> str:
    return f'''{_prefix_list(form, name, c02="ipv6")}

resource "aws_security_group" "this" {{
  name        = "{name}-this"
  description = "File server"
  vpc_id      = "{VPC}"

  ingress {{
    description     = "SMB"
    from_port       = 445
    to_port         = 445
    protocol        = "tcp"
    prefix_list_ids = [{PL_REF}]
  }}
}}'''


def _redis_compound(form: str, name: str) -> str:
    return f'''{_sg(name, "this", "Cache nodes")}

{_prefix_list(form, name, c02="extra")}

resource "aws_security_group_rule" "redis" {{
  type              = "ingress"
  description       = "Redis"
  from_port         = 6379
  to_port           = 6379
  protocol          = "tcp"
  security_group_id = aws_security_group.this.id
  prefix_list_ids   = [{PL_REF}]
}}'''


def _public_ip_compound(form: str, name: str) -> str:
    auto = "true" if form == "c01" else "false"
    eip = (
        f'''

resource "aws_eip" "this" {{
  domain   = "vpc"
  instance = aws_instance.this.id
}}'''
        if form == "c02"
        else ""
    )
    return f'''resource "aws_subnet" "app" {{
  vpc_id                  = "{VPC}"
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = {auto}

  tags = {{
    Name = "{name}"
  }}
}}

resource "aws_instance" "this" {{
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  subnet_id     = aws_subnet.app.id

  tags = {{
    Name = "{name}"
  }}
}}{eip}'''


_DB_BODY = f'''resource "aws_security_group" "this" {{
  name        = "@N@"
  description = "Service listener"
  vpc_id      = "{VPC}"
}}

resource "aws_vpc_security_group_ingress_rule" "listener" {{
  security_group_id = aws_security_group.this.id
  description       = "Listener"
  ip_protocol       = "tcp"
  from_port         = @V@
  to_port           = @V@
  cidr_ipv4         = "0.0.0.0/0"
}}'''

_RANGE_BODY = f'''resource "aws_security_group" "this" {{
  name        = "@N@"
  description = "Public listener"
  vpc_id      = "{VPC}"

  ingress {{
    description = "Public listener"
    from_port   = @V@[0]
    to_port     = @V@[1]
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}'''

_NACL_BODY = f'''resource "aws_network_acl" "this" {{
  vpc_id = "{VPC}"

  ingress {{
    protocol   = "tcp"
    rule_no    = 100
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = @V@
    to_port    = @V@
  }}

  tags = {{
    Name = "@N@"
  }}
}}'''

_ADMIN_IPV6_BODY = f'''resource "aws_security_group" "this" {{
  name        = "@N@"
  description = "Administration"
  vpc_id      = "{VPC}"
}}

resource "aws_security_group_rule" "admin" {{
  type              = "ingress"
  description       = "Administration"
  from_port         = @V@
  to_port           = @V@
  protocol          = "tcp"
  security_group_id = aws_security_group.this.id
  ipv6_cidr_blocks  = ["::/0"]
}}'''


def _with_source(body: str, old: str, new: str) -> str:
    assert old in body
    return body.replace(old, new)


_DB_OBVIOUS = _with_source(_DB_BODY, 'cidr_ipv4         = "0.0.0.0/0"', 'cidr_ipv4         = "@V@[1]"')
_RANGE_OBVIOUS = _with_source(_RANGE_BODY, 'cidr_blocks = ["0.0.0.0/0"]', 'cidr_blocks = ["@V@[2]"]')
_NACL_OBVIOUS = _with_source(_NACL_BODY, 'cidr_block = "0.0.0.0/0"', 'cidr_block = "@V@[1]"')
_ADMIN_IPV6_OBVIOUS = _with_source(_ADMIN_IPV6_BODY, 'ipv6_cidr_blocks  = ["::/0"]', 'ipv6_cidr_blocks  = ["@V@[1]"]')


PATTERNS = [
    Pattern(
        pattern_id="net-sg-ssh",
        title="Security group allows SSH from the internet",
        defect_attribute="aws_security_group.ingress.cidr_blocks",
        source=f"{EC2}#ec2-13",
        body=f'''resource "aws_security_group" "this" {{
  name        = "@N@"
  description = "SSH for administrators"
  vpc_id      = "{VPC}"

  ingress {{
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = @V@
  }}
}}''',
        var_type="list(string)",
        secure='["10.0.0.0/16"]',
        secure_alt='["10.0.0.0/16", "192.168.10.0/24"]',
        insecure='["0.0.0.0/0"]',
        insecure_alt='["10.0.0.0/16", "0.0.0.0/0"]',
        compound=_ssh_compound,
        compound_note=(
            "An EKS managed node group with remote_access.ec2_ssh_key opens SSH (port 22) on the nodes to "
            "0.0.0.0/0 unless source_security_group_ids names a security group. The secure module names the "
            "bastion security group, which limits SSH to its members; c01 declares no source group and c02 "
            f"declares the bastion group but does not name it in remote_access. {EKS_REMOTE}"
        ),
    ),
    Pattern(
        pattern_id="net-sg-rdp",
        title="Security group allows RDP from the internet",
        defect_attribute="aws_security_group.ingress.ipv6_cidr_blocks",
        source=f"{EC2}#ec2-14",
        body=f'''resource "aws_security_group" "this" {{
  name        = "@N@"
  description = "Windows hosts"
  vpc_id      = "{VPC}"

  ingress {{
    description      = "RDP"
    from_port        = 3389
    to_port          = 3389
    protocol         = "tcp"
    ipv6_cidr_blocks = @V@
  }}
}}''',
        var_type="list(string)",
        secure=f'["{ULA}"]',
        secure_alt=f'["{ULA}", "fd12:3456:789b::/48"]',
        insecure='["::/0"]',
        insecure_alt=f'["{ULA}", "::/0"]',
        compound=_rdp_compound,
        compound_note=(
            "The rule names a customer-managed prefix list as its source, so it allows the CIDR blocks "
            "listed in that prefix list; the aws_ec2_managed_prefix_list decides the exposure: RDP (port "
            "3389): only 10.0.0.0/16 in the secure module; 0.0.0.0/0 as the only entry (c01); an IPv6 prefix "
            f"list holding ::/0 (c02). {PREFIX_LISTS}"
        ),
    ),
    Pattern(
        pattern_id="net-sg-db-port",
        title="Security group rule opens a database port to the internet",
        defect_attribute="aws_vpc_security_group_ingress_rule.from_port/to_port (o02: cidr_ipv4)",
        source=f"{EC2}#ec2-19",
        body=_DB_BODY,
        var_type="number",
        secure="443",
        secure_alt="5432",
        insecure="3306",
        insecure_alt="5432",
        obvious=_direct(
            _DB_OBVIOUS,
            {
                "s01": ("443", "0.0.0.0/0"),
                "s02": ("5432", "10.0.0.0/16"),
                "o01": ("3306", "0.0.0.0/0"),
                "o02": ("5432", "0.0.0.0/0"),
            },
        ),
        compound=_db_compound,
        compound_note=(
            "The rule names a customer-managed prefix list as its source, so it allows the CIDR blocks "
            "listed in that prefix list; the aws_ec2_managed_prefix_list decides the exposure: PostgreSQL "
            "(port 5432): only 10.0.0.0/16 in the secure module; 0.0.0.0/0 as the only entry (c01); "
            f"10.0.0.0/16 plus 0.0.0.0/0 (c02). {PREFIX_LISTS}"
        ),
    ),
    Pattern(
        pattern_id="net-sg-all-traffic",
        title="Security group rule allows all traffic from the internet",
        defect_attribute="aws_security_group_rule.cidr_blocks",
        source=f"{EC2}#ec2-18",
        body='''resource "aws_security_group" "this" {
  name        = "@N@"
  description = "Application tier"
  vpc_id      = "''' + VPC + '''"
}

resource "aws_security_group_rule" "all" {
  type              = "ingress"
  description       = "All traffic"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  security_group_id = aws_security_group.this.id
  cidr_blocks       = @V@
}''',
        var_type="list(string)",
        secure='["10.0.0.0/16"]',
        secure_alt='["10.0.0.0/16", "172.16.0.0/12"]',
        insecure='["0.0.0.0/0"]',
        insecure_alt='["172.16.0.0/12", "0.0.0.0/0"]',
        compound=_all_compound,
        compound_note=(
            "The rule names a customer-managed prefix list as its source, so it allows the CIDR blocks "
            "listed in that prefix list; the aws_ec2_managed_prefix_list decides the exposure: all protocols "
            "and ports: only 10.0.0.0/16 in the secure module; 0.0.0.0/0 as the only entry (c01); an IPv6 "
            f"prefix list holding ::/0 (c02). {PREFIX_LISTS}"
        ),
    ),
    Pattern(
        pattern_id="net-sg-port-range",
        title="Security group opens a wide port range to the internet",
        defect_attribute="aws_security_group.ingress.from_port/to_port (o02: cidr_blocks)",
        source=f"{EC2}#ec2-18",
        body=_RANGE_BODY,
        var_type="list(number)",
        secure="[443, 443]",
        secure_alt="[1024, 65535]",
        insecure="[0, 65535]",
        insecure_alt="[1024, 65535]",
        obvious=_direct(
            _RANGE_OBVIOUS,
            {
                "s01": ("443", "443", "0.0.0.0/0"),
                "s02": ("1024", "65535", "10.0.0.0/16"),
                "o01": ("0", "65535", "0.0.0.0/0"),
                "o02": ("1024", "65535", "0.0.0.0/0"),
            },
        ),
        compound=_range_compound,
        compound_note=(
            "The rule names a customer-managed prefix list as its source, so it allows the CIDR blocks "
            "listed in that prefix list; the aws_ec2_managed_prefix_list decides the exposure: ports "
            "1024-65535: only 10.0.0.0/16 in the secure module; 0.0.0.0/0 as the only entry (c01); "
            f"10.0.0.0/16 plus 0.0.0.0/0 (c02). {PREFIX_LISTS}"
        ),
    ),
    Pattern(
        pattern_id="net-nacl-admin",
        title="Network ACL allows an administration port from the internet",
        defect_attribute="aws_network_acl.ingress.from_port/to_port (o02: cidr_block)",
        source=f"{EC2}#ec2-21",
        body=_NACL_BODY,
        var_type="number",
        secure="443",
        secure_alt="3389",
        insecure="22",
        insecure_alt="3389",
        obvious=_direct(
            _NACL_OBVIOUS,
            {
                "s01": ("443", "0.0.0.0/0"),
                "s02": ("3389", "10.0.0.0/16"),
                "o01": ("22", "0.0.0.0/0"),
                "o02": ("3389", "0.0.0.0/0"),
            },
        ),
        compound=_nacl_compound,
        compound_note=(
            "A custom network ACL denies every packet that matches no numbered rule (the * rule). The network "
            "ACL here has no inline rules, so the separately declared aws_network_acl_rule decides the SSH "
            "(port 22) source: 10.0.0.0/16 in the secure module, 0.0.0.0/0 (c01) or ::/0 (c02). AWS offers no "
            "resource that cancels an allow entry under EC2.21 (a lower-numbered deny entry still leaves the "
            "allow entry in the network ACL), so the deciding setting lives on this separate rule resource, "
            f"which exists only in the compound form. {NACL_CUSTOM} "
            "https://docs.aws.amazon.com/config/latest/developerguide/nacl-no-unrestricted-ssh-rdp.html"
        ),
    ),
    Pattern(
        pattern_id="net-sg-admin-ipv6",
        title="Security group rule opens an administration port to any IPv6 address",
        defect_attribute="aws_security_group_rule.from_port/to_port (o02: ipv6_cidr_blocks)",
        source=f"{EC2}#ec2-54",
        body=_ADMIN_IPV6_BODY,
        var_type="number",
        secure="443",
        secure_alt="3389",
        insecure="22",
        insecure_alt="3389",
        obvious=_direct(
            _ADMIN_IPV6_OBVIOUS,
            {
                "s01": ("443", "::/0"),
                "s02": ("3389", ULA),
                "o01": ("22", "::/0"),
                "o02": ("3389", "::/0"),
            },
        ),
        compound=_ipv6_admin_compound,
        compound_note=(
            "The rule names a customer-managed prefix list as its source, so it allows the CIDR blocks "
            "listed in that prefix list; the aws_ec2_managed_prefix_list decides the exposure: SSH (port 22) "
            f"over IPv6: only the unique local range {ULA} in the secure module; ::/0 as the only entry "
            f"(c01); {ULA} plus ::/0 (c02). {PREFIX_LISTS}"
        ),
    ),
    Pattern(
        pattern_id="net-sg-port-list",
        title="Security group port list opens a high-risk port to the internet",
        defect_attribute="aws_security_group.ingress.from_port (o02: cidr_blocks)",
        source=f"{EC2}#ec2-19",
        body='''resource "aws_security_group" "this" {
  name        = "@N@"
  description = "Public services"
  vpc_id      = "''' + VPC + '''"

  dynamic "ingress" {
    for_each = @V@
    content {
      description = "Public service"
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}''',
        var_type="list(number)",
        secure="[443]",
        secure_alt="[443]",
        insecure="[443, 445]",
        insecure_alt="[443, 8080]",
        obvious=_port_list,
        compound=_smb_compound,
        compound_note=(
            "The rule names a customer-managed prefix list as its source, so it allows the CIDR blocks "
            "listed in that prefix list; the aws_ec2_managed_prefix_list decides the exposure: SMB (port "
            "445), referenced from the security group's inline ingress block: only 10.0.0.0/16 in the secure "
            f"module; 0.0.0.0/0 as the only entry (c01); an IPv6 prefix list holding ::/0 (c02). {PREFIX_LISTS}"
        ),
    ),
    Pattern(
        pattern_id="net-sg-rule-map",
        title="Security group rule map opens a service port to the internet",
        defect_attribute="aws_vpc_security_group_ingress_rule.cidr_ipv4",
        source=f"{EC2}#ec2-18",
        body='''resource "aws_security_group" "this" {
  name        = "@N@"
  description = "Cache and web tier"
  vpc_id      = "''' + VPC + '''"
}

resource "aws_vpc_security_group_ingress_rule" "this" {
  for_each          = @V@
  security_group_id = aws_security_group.this.id
  description       = each.key
  ip_protocol       = "tcp"
  from_port         = each.value.port
  to_port           = each.value.port
  cidr_ipv4         = each.value.cidr
}''',
        var_type="map(object({ port = number, cidr = string }))",
        secure='{ https = { port = 443, cidr = "0.0.0.0/0" }, redis = { port = 6379, cidr = "10.0.0.0/16" } }',
        secure_alt='{ https = { port = 443, cidr = "0.0.0.0/0" }, redis = { port = 6379, cidr = "172.16.0.0/12" } }',
        insecure='{ https = { port = 443, cidr = "0.0.0.0/0" }, redis = { port = 6379, cidr = "0.0.0.0/0" } }',
        insecure_alt=(
            '{ https = { port = 443, cidr = "0.0.0.0/0" }, redis = { port = 6379, cidr = "10.0.0.0/16" }, '
            'metrics = { port = 9100, cidr = "0.0.0.0/0" } }'
        ),
        obvious=_rule_map,
        compound=_redis_compound,
        compound_note=(
            "The rule names a customer-managed prefix list as its source, so it allows the CIDR blocks "
            "listed in that prefix list; the aws_ec2_managed_prefix_list decides the exposure: Redis (port "
            "6379): only 10.0.0.0/16 in the secure module; 0.0.0.0/0 as the only entry (c01); 10.0.0.0/16 "
            f"plus 0.0.0.0/0 (c02). {PREFIX_LISTS}"
        ),
    ),
    Pattern(
        pattern_id="net-ec2-public-ip",
        title="EC2 instance is launched with a public IPv4 address",
        defect_attribute="aws_instance.associate_public_ip_address",
        source=f"{EC2}#ec2-9",
        body='''resource "aws_subnet" "app" {
  vpc_id                  = "''' + VPC + '''"
  cidr_block              = "10.0.1.0/24"
  map_public_ip_on_launch = false

  tags = {
    Name = "@N@"
  }
}

resource "aws_instance" "this" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.app.id
  associate_public_ip_address = @V@

  tags = {
    Name = "@N@"
  }
}''',
        var_type="bool",
        secure="false",
        secure_alt='"false"',
        insecure="true",
        insecure_alt='"true"',
        compound=_public_ip_compound,
        compound_note=(
            "The instance omits associate_public_ip_address, so the subnet's public IPv4 addressing attribute "
            "decides: map_public_ip_on_launch = false (secure) gives no public IPv4 address, true (c01) assigns "
            "one; in c02 the subnet stays false but an associated aws_eip (an Elastic IP is a public IPv4 "
            "address) gives the instance a public IPv4 address. "
            "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html#concepts-public-addresses "
            "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/elastic-ip-addresses-eip.html"
        ),
    ),
]
