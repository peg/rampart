// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"errors"
	"fmt"
	"testing"
)

func TestPrintsErrorOnlySilencesBareExitCodes(t *testing.T) {
	if printsError(exitCodeError{code: 2}) {
		t.Error("a bare exit code should stay silent")
	}
	wrapped := fmt.Errorf("schtasks /Create: %w", exitCodeError{code: 1})
	if !printsError(wrapped) || ExitCode(wrapped) != 1 {
		t.Error("a wrapped exit code must be printed and keep its code")
	}
	if !printsError(errors.New("plain")) {
		t.Error("a plain error must be printed")
	}
}
