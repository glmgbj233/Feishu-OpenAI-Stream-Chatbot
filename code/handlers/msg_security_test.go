package handlers

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
)

func TestBuildProcessingCardDoesNotIncludeAssistantText(t *testing.T) {
	const attackerText = "streamed assistant output POC_MARKER"

	card, err := buildProcessingCard()
	if err != nil {
		t.Fatalf("buildProcessingCard() error = %v", err)
	}

	if !strings.Contains(card, "正在生成，请稍等...") {
		t.Fatalf("buildProcessingCard() = %q, want processing status text", card)
	}

	if strings.Contains(card, attackerText) || strings.Contains(card, "POC_MARKER") {
		t.Fatalf("buildProcessingCard() leaked attacker-controlled text: %q", card)
	}
}

func TestLLMGeneratedTextDoesNotReachCardPatchPayload(t *testing.T) {
	const attackerText = "streamed assistant output POC_MARKER"

	vulnerableCard, err := newSendCardWithOutHeader(withMainText(attackerText))
	if err != nil {
		t.Fatalf("newSendCardWithOutHeader(vulnerable) error = %v", err)
	}
	fakePatchSinkBeforeFix := vulnerableCard
	if !strings.Contains(fakePatchSinkBeforeFix, "POC_MARKER") {
		t.Fatalf("fake card patch sink did not receive PoC marker: %q", fakePatchSinkBeforeFix)
	}

	processingCard, err := buildProcessingCard()
	if err != nil {
		t.Fatalf("buildProcessingCard() error = %v", err)
	}
	finalCard, err := buildFinalStatusCard("回答已发送，请查看聊天消息")
	if err != nil {
		t.Fatalf("buildFinalStatusCard() error = %v", err)
	}
	fakePatchSinkAfterFix := processingCard + "\n" + finalCard
	if strings.Contains(fakePatchSinkAfterFix, "POC_MARKER") {
		t.Fatalf("fixed card patch sink still received LLM-generated marker: %q", fakePatchSinkAfterFix)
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

func TestDecodeGeneratedImageAcceptsValidPng(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 1, 1))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png encode failed: %v", err)
	}
	pngBase64 := base64.StdEncoding.EncodeToString(buf.Bytes())

	got, err := decodeGeneratedImage(pngBase64)
	if err != nil {
		t.Fatalf("decodeGeneratedImage() error = %v", err)
	}

	want := buf.Bytes()
	if string(got) != string(want) {
		t.Fatalf("decodeGeneratedImage() returned %d bytes, want %d", len(got), len(want))
	}
}

func TestDecodeGeneratedImageRejectsNonImagePayload(t *testing.T) {
	const attackerPayload = "TExNLWdlbmVyYXRlZCBwb3N0LWltYWdlIGJ5dGVzOiBQT0NfTUFSS0VS"

	decoded, err := base64.StdEncoding.DecodeString(attackerPayload)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	fakeUploadSink := string(decoded)
	if !strings.Contains(fakeUploadSink, "POC_MARKER") {
		t.Fatalf("fake upload sink did not receive PoC marker: %q", fakeUploadSink)
	}

	if _, err := decodeGeneratedImage(attackerPayload); err == nil {
		t.Fatalf("decodeGeneratedImage() error = nil, want rejection before Feishu upload sink")
	}
}
