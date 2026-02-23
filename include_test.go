package sshconf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseFile_WithInclude(t *testing.T) {
	// Create temporary directory for test files
	tmpDir, err := os.MkdirTemp("", "sshconf-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create main config file
	mainConfig := `
Host main-server
    User mainuser
    Hostname main.example.com

Include ` + filepath.Join(tmpDir, "included.conf") + `

Host after-include
    User afteruser
`
	mainPath := filepath.Join(tmpDir, "main.conf")
	if err := os.WriteFile(mainPath, []byte(mainConfig), 0644); err != nil {
		t.Fatalf("Failed to write main config: %v", err)
	}

	// Create included config file
	includedConfig := `
Host included-server
    User includeduser
    Port 2222
`
	if err := os.WriteFile(filepath.Join(tmpDir, "included.conf"), []byte(includedConfig), 0644); err != nil {
		t.Fatalf("Failed to write included config: %v", err)
	}

	// Parse main config
	config, err := ParseFile(mainPath)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	// Check that we have all hosts
	if len(config.Hosts) != 3 {
		t.Fatalf("Expected 3 hosts, got %d", len(config.Hosts))
	}

	// Check main-server
	if config.Hosts[0].Pattern != "main-server" {
		t.Errorf("Expected first host 'main-server', got '%s'", config.Hosts[0].Pattern)
	}

	// Check included-server
	if config.Hosts[1].Pattern != "included-server" {
		t.Errorf("Expected second host 'included-server', got '%s'", config.Hosts[1].Pattern)
	}
	if config.Hosts[1].Config.Port != 2222 {
		t.Errorf("Expected port 2222 for included-server, got %d", config.Hosts[1].Config.Port)
	}

	// Check after-include
	if config.Hosts[2].Pattern != "after-include" {
		t.Errorf("Expected third host 'after-include', got '%s'", config.Hosts[2].Pattern)
	}
}

func TestParseFile_IncludeWithGlob(t *testing.T) {
	// Create temporary directory for test files
	tmpDir, err := os.MkdirTemp("", "sshconf-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create main config
	mainConfig := `
Host main
    User mainuser

Include ` + filepath.Join(tmpDir, "*.conf") + `
`
	mainPath := filepath.Join(tmpDir, "main.conf")
	if err := os.WriteFile(mainPath, []byte(mainConfig), 0644); err != nil {
		t.Fatalf("Failed to write main config: %v", err)
	}

	// Create included configs
	config1 := `
Host server1
    User user1
`
	if err := os.WriteFile(filepath.Join(tmpDir, "01.conf"), []byte(config1), 0644); err != nil {
		t.Fatalf("Failed to write config1: %v", err)
	}

	config2 := `
Host server2
    User user2
`
	if err := os.WriteFile(filepath.Join(tmpDir, "02.conf"), []byte(config2), 0644); err != nil {
		t.Fatalf("Failed to write config2: %v", err)
	}

	// Parse
	parsedConfig, err := ParseFile(mainPath)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	// Should have main + 2 included hosts
	if len(parsedConfig.Hosts) != 3 {
		t.Fatalf("Expected 3 hosts, got %d", len(parsedConfig.Hosts))
	}
}

func TestParseFile_IncludeRelativePath(t *testing.T) {
	// Create temporary directory for test files
	tmpDir, err := os.MkdirTemp("", "sshconf-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create subdirectory
	subDir := filepath.Join(tmpDir, "subdir")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatalf("Failed to create subdir: %v", err)
	}

	// Create main config in subdir
	mainConfig := `
Host main
    User mainuser

Include other.conf
`
	mainPath := filepath.Join(subDir, "main.conf")
	if err := os.WriteFile(mainPath, []byte(mainConfig), 0644); err != nil {
		t.Fatalf("Failed to write main config: %v", err)
	}

	// Create included config in same directory
	includedConfig := `
Host other
    User otheruser
`
	if err := os.WriteFile(filepath.Join(subDir, "other.conf"), []byte(includedConfig), 0644); err != nil {
		t.Fatalf("Failed to write included config: %v", err)
	}

	// Parse
	config, err := ParseFile(mainPath)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	if len(config.Hosts) != 2 {
		t.Fatalf("Expected 2 hosts, got %d", len(config.Hosts))
	}

	if config.Hosts[1].Pattern != "other" {
		t.Errorf("Expected second host 'other', got '%s'", config.Hosts[1].Pattern)
	}
}

func TestParseFile_IncludeInHostBlock(t *testing.T) {
	// Create temporary directory for test files
	tmpDir, err := os.MkdirTemp("", "sshconf-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create config with Include inside Host block
	mainConfig := `
Host specific
    User specificuser
    Include ` + filepath.Join(tmpDir, "conditional.conf") + `

Host *
    User defaultuser
`
	mainPath := filepath.Join(tmpDir, "main.conf")
	if err := os.WriteFile(mainPath, []byte(mainConfig), 0644); err != nil {
		t.Fatalf("Failed to write main config: %v", err)
	}

	// Create conditional config
	conditionalConfig := `
Host conditional
    User conditionaluser
    Port 3333
`
	if err := os.WriteFile(filepath.Join(tmpDir, "conditional.conf"), []byte(conditionalConfig), 0644); err != nil {
		t.Fatalf("Failed to write conditional config: %v", err)
	}

	// Parse
	config, err := ParseFile(mainPath)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	// Check that Include inside Host block works
	if len(config.Hosts) != 3 {
		t.Fatalf("Expected 3 hosts, got %d", len(config.Hosts))
	}
}

func TestParseFile_IncludeNotFound(t *testing.T) {
	// Create temporary directory
	tmpDir, err := os.MkdirTemp("", "sshconf-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Create main config with non-existent include
	mainConfig := `
Host main
    User mainuser

Include /nonexistent/path/*.conf
`
	mainPath := filepath.Join(tmpDir, "main.conf")
	if err := os.WriteFile(mainPath, []byte(mainConfig), 0644); err != nil {
		t.Fatalf("Failed to write main config: %v", err)
	}

	// Parse should not fail, just skip non-existent includes
	config, err := ParseFile(mainPath)
	if err != nil {
		t.Fatalf("ParseFile should not fail for missing include: %v", err)
	}

	if len(config.Hosts) != 1 {
		t.Fatalf("Expected 1 host, got %d", len(config.Hosts))
	}
}

func TestParseFile_WithTilde(t *testing.T) {
	// Test that ~ is expanded to home directory
	home := os.Getenv("HOME")
	if home == "" {
		t.Skip("HOME environment variable not set")
	}

	// Create .ssh directory if it doesn't exist
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatalf("Failed to create .ssh dir: %v", err)
	}

	// Create a test config file
	testConfig := `
Host test
    User testuser
`
	testConfigPath := filepath.Join(sshDir, "test_config.conf")
	if err := os.WriteFile(testConfigPath, []byte(testConfig), 0644); err != nil {
		t.Fatalf("Failed to write test config: %v", err)
	}
	defer os.Remove(testConfigPath)

	// Create main config using ~
	mainConfig := `
Host main
    User mainuser

Include ~/.ssh/test_config.conf
`
	tmpDir, err := os.MkdirTemp("", "sshconf-test")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	mainPath := filepath.Join(tmpDir, "main.conf")
	if err := os.WriteFile(mainPath, []byte(mainConfig), 0644); err != nil {
		t.Fatalf("Failed to write main config: %v", err)
	}

	// Parse
	config, err := ParseFile(mainPath)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}

	if len(config.Hosts) != 2 {
		t.Fatalf("Expected 2 hosts, got %d", len(config.Hosts))
	}

	if config.Hosts[1].Pattern != "test" {
		t.Errorf("Expected second host 'test', got '%s'", config.Hosts[1].Pattern)
	}
}
