terraform {
  required_version = ">= 1.6.0"
}

resource "aws_iam_policy" "ai_agent_wildcard" {
  name   = "cloud-ai-agent-policy"
  policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
}
