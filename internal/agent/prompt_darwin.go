// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"text/template"
)

var scriptTemplate = template.Must(template.New("script").Parse(`
var app = Application.currentApplication()
app.includeStandardAdditions = true
app.displayDialog(
	"` + promptDarwinPINSerial + `" +
	"` + promptDarwinPINTries + `\n\n" +
	"` + promptPINEnter + `", {
    defaultAnswer: "",
	withTitle: "` + promptPINTitle + `",
    buttons: ["` + promptPINCancel + `", "` + promptPINOK + `"],
    defaultButton: "` + promptPINOK + `",
	cancelButton: "` + promptPINCancel + `",
    hiddenAnswer: true,
})`))

func getPIN(serial uint32, retries int) (string, error) {
	script := new(bytes.Buffer)
	if err := scriptTemplate.Execute(script, map[string]interface{}{
		"Serial": serial, "Tries": retries,
	}); err != nil {
		return "", err
	}

	c := exec.Command("osascript", "-s", "se", "-l", "JavaScript")
	c.Stdin = script
	out, err := c.Output()
	defer clear(out)
	if err != nil {
		return "", fmt.Errorf(promptDarwinPINExecuteError, err)
	}
	var x struct {
		PIN string `json:"textReturned"`
	}
	if err := json.Unmarshal(out, &x); err != nil {
		return "", fmt.Errorf(promptDarwinPINParseError, err)
	}
	return x.PIN, nil
}
