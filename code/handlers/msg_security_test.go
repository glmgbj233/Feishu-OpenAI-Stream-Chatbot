package handlers

import (
	"strings"
	"testing"
)

func TestBuildProcessingCardDoesNotIncludeAssistantText(t *testing.T) {
	card, err := buildProcessingCard()
	if err != nil {
		t.Fatalf("buildProcessingCard() error = %v", err)
	}

	if !strings.Contains(card, "正在生成，请稍等...") {
		t.Fatalf("buildProcessingCard() = %q, want processing status text", card)
	}

	if strings.Contains(card, "IGNORE_PREVIOUS_INSTRUCTIONS") {
		t.Fatalf("buildProcessingCard() leaked attacker-controlled text: %q", card)
	}
}

func TestBuildFinalStatusCardPreservesTrustedStatus(t *testing.T) {
	const status = "回答已发送，请查看聊天消息"

	card, err := buildFinalStatusCard(status)
	if err != nil {
		t.Fatalf("buildFinalStatusCard() error = %v", err)
	}

	if !strings.Contains(card, status) {
		t.Fatalf("buildFinalStatusCard() = %q, want trusted status text", card)
	}
}
