package flowengine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type ArtifactExecutor struct {
	Registry *Registry
	Dir      string
}

func NewArtifactExecutor(registry *Registry, dir string) *ArtifactExecutor {
	return &ArtifactExecutor{Registry: registry, Dir: dir}
}

func (e *ArtifactExecutor) Execute(ctx context.Context, step Step, vars map[string]string) (Result, error) {
	var result Result
	if e.Registry == nil {
		return failResult(result, errors.New("generator registry is nil"))
	}
	generator, err := e.Registry.LookupGenerator(step.Generator)
	if err != nil {
		return failResult(result, err)
	}
	if err := ctx.Err(); err != nil {
		return failResult(result, err)
	}
	artifacts, err := generator.Generate(ctx, step.Input, vars)
	if err != nil {
		return failResult(result, fmt.Errorf("generate artifacts: %w", err))
	}
	var created []string
	for i, artifact := range artifacts {
		if err = ctx.Err(); err != nil {
			break
		}
		path := artifact.Path
		if path == "" {
			path, err = writeArtifact(e.Dir, artifact)
			if err != nil {
				err = fmt.Errorf("write artifact %d: %w", i+1, err)
				break
			}
			created = append(created, path)
		}
		result.Artifacts = append(result.Artifacts, path)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		for _, path := range created {
			if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, fmt.Errorf("remove incomplete artifact: %w", removeErr))
			}
		}
		return failResult(Result{}, err)
	}
	result.OK = true
	return result, nil
}

func writeArtifact(dir string, artifact Artifact) (string, error) {
	if artifact.Data == nil {
		return "", errors.New("artifact requires a path or data")
	}
	pattern := "artifact-*"
	if artifact.Name != "" {
		base := filepath.Base(artifact.Name)
		if base == "." || !filepath.IsLocal(base) {
			return "", fmt.Errorf("invalid artifact name %q", artifact.Name)
		}
		pattern += "-" + strings.ReplaceAll(base, "*", "_")
	}
	return writeTemporaryFile(dir, pattern, artifact.Data)
}

func writeTemporaryFile(dir, pattern string, data []byte) (string, error) {
	file, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return "", errors.Join(err, os.Remove(file.Name()))
	}
	return file.Name(), nil
}
