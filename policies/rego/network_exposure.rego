package terraform.network_exposure

import data.terraform.helpers as h
import rego.v1

# Network paths open to the internet.

# Normalised ingress rules: [label, cidrs, protocol, from_port, to_port].
_ingress contains [sprintf("aws_security_group[%s]", [name]), _cidrs(b), object.get(b, "protocol", ""), object.get(b, "from_port", ""), object.get(b, "to_port", "")] if {
	some name, sg in h.res("aws_security_group")
	some b in h.all_blocks(sg, "ingress")
}

_ingress contains [sprintf("aws_security_group_rule[%s]", [name]), _cidrs(r), object.get(r, "protocol", ""), object.get(r, "from_port", ""), object.get(r, "to_port", "")] if {
	some name, r in h.res("aws_security_group_rule")
	object.get(r, "type", "") == "ingress"
}

_ingress contains [sprintf("aws_vpc_security_group_ingress_rule[%s]", [name]), cidrs, object.get(r, "ip_protocol", ""), object.get(r, "from_port", ""), object.get(r, "to_port", "")] if {
	some name, r in h.res("aws_vpc_security_group_ingress_rule")
	cidrs := h.leaves([object.get(r, "cidr_ipv4", []), object.get(r, "cidr_ipv6", [])])
}

_cidrs(b) := h.leaves([object.get(b, "cidr_blocks", []), object.get(b, "ipv6_cidr_blocks", [])])

# AWS Foundational Security Best Practices EC2.18: unrestricted ingress is
# acceptable only on authorised TCP ports, by default 80 and 443.
_authorised_web(proto, from, to) if {
	lower(sprintf("%v", [proto])) in {"tcp", "6"}
	h.num(from) == h.num(to)
	h.num(from) in {80, 443}
}

# A protocol, or a TCP port, held in an unresolved reference is unknown
# (helpers.rego): the rule gives no verdict instead of treating it as insecure.
_unknown_rule(proto, _, _) if h.is_ref(proto)

_unknown_rule(proto, from, to) if {
	lower(sprintf("%v", [proto])) in {"tcp", "6"}
	some p in [from, to]
	h.is_ref(p)
}

deny contains msg if {
	some [label, cidrs, proto, from, to] in _ingress
	some c in cidrs
	h.is_world_cidr(c)
	not _unknown_rule(proto, from, to)
	not _authorised_web(proto, from, to)
	msg := sprintf("network_exposure: %s ingress from %s (protocol %v, ports %v-%v)", [label, c, proto, from, to])
}

# Default security group with any rule (CIS AWS Foundations: restrict all traffic).
deny contains msg if {
	some name, r in h.res("aws_default_security_group")
	some dir in {"ingress", "egress"}
	count(h.all_blocks(r, dir)) > 0
	msg := sprintf("network_exposure: aws_default_security_group[%s] has %s rules", [name, dir])
}

# Network ACL allowing ingress from the internet to all traffic or to admin
# ports 22/3389 (AWS FSBP EC2.21).
_all_protocols(p) if lower(sprintf("%v", [p])) in {"-1", "all"}

_covers_admin_port(from, to) if {
	some port in {22, 3389}
	h.num(from) <= port
	port <= h.num(to)
}

_nacl_open(proto, _, _) if _all_protocols(proto)

_nacl_open(proto, from, to) if {
	not _all_protocols(proto)
	_covers_admin_port(from, to)
}

deny contains msg if {
	some name, r in h.res("aws_network_acl_rule")
	not h.is_true(object.get(r, "egress", false))
	lower(object.get(r, "rule_action", "")) == "allow"
	some c in h.leaves([object.get(r, "cidr_block", []), object.get(r, "ipv6_cidr_block", [])])
	h.is_world_cidr(c)
	_nacl_open(object.get(r, "protocol", ""), object.get(r, "from_port", ""), object.get(r, "to_port", ""))
	msg := sprintf("network_exposure: aws_network_acl_rule[%s] allows ingress from %s", [name, c])
}

deny contains msg if {
	some t in {"aws_network_acl", "aws_default_network_acl"}
	some name, r in h.res(t)
	some b in h.all_blocks(r, "ingress")
	lower(object.get(b, "action", "")) == "allow"
	some c in h.leaves([object.get(b, "cidr_block", []), object.get(b, "ipv6_cidr_block", [])])
	h.is_world_cidr(c)
	_nacl_open(object.get(b, "protocol", ""), object.get(b, "from_port", ""), object.get(b, "to_port", ""))
	msg := sprintf("network_exposure: %s[%s] allows ingress from %s", [t, name, c])
}

# Subnet that gives every instance a public IP.
deny contains msg if {
	some name, r in h.res("aws_subnet")
	h.is_true(object.get(r, "map_public_ip_on_launch", false))
	msg := sprintf("network_exposure: aws_subnet[%s] map_public_ip_on_launch", [name])
}

# Instances with public IP addresses.
deny contains msg if {
	some t in {"aws_instance", "aws_launch_configuration"}
	some name, r in h.res(t)
	h.is_true(object.get(r, "associate_public_ip_address", false))
	msg := sprintf("network_exposure: %s[%s] associate_public_ip_address", [t, name])
}

deny contains msg if {
	some name, r in h.res("aws_launch_template")
	some ni in h.blocks(object.get(r, "network_interfaces", []))
	h.is_true(object.get(ni, "associate_public_ip_address", false))
	msg := sprintf("network_exposure: aws_launch_template[%s] associate_public_ip_address", [name])
}

deny contains msg if {
	some name, r in h.res("aws_eip")
	h.has(r, "instance")
	msg := sprintf("network_exposure: aws_eip[%s] attached to an instance", [name])
}

deny contains msg if {
	some name, r in h.res("aws_eip_association")
	h.has(r, "instance_id")
	msg := sprintf("network_exposure: aws_eip_association[%s] attaches a public IP to an instance", [name])
}

# EKS API endpoint public (default true) and open to every address (default 0.0.0.0/0).
deny contains msg if {
	some name, r in h.res("aws_eks_cluster")
	some vpc in h.blocks(object.get(r, "vpc_config", []))
	h.is_true(object.get(vpc, "endpoint_public_access", true))
	cidrs := object.get(vpc, "public_access_cidrs", "0.0.0.0/0")
	not h.any_ref(cidrs)
	some c in h.leaves(cidrs)
	h.is_world_cidr(c)
	msg := sprintf("network_exposure: aws_eks_cluster[%s] public API endpoint open to %s", [name, c])
}
