variable "config_value" {
  type = map(object({ port = number, cidr = string }))
}
