<?php
// This file is part of Moodle - http://moodle.org/
//
// Moodle is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Moodle is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Moodle.  If not, see <http://www.gnu.org/licenses/>.

/**
 * Forgot password page.
 *
 * @package    core
 * @subpackage auth
 * @copyright  2006 Petr Skoda {@link http://skodak.org}
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
defined('MOODLE_INTERNAL') || die();

require_once($CFG->libdir.'/formslib.php');
require_once($CFG->dirroot.'/user/lib.php');
require_once('lib.php');

/**
 * Reset forgotten password form definition.
 *
 * @package    core
 * @subpackage auth
 * @copyright  2006 Petr Skoda {@link http://skodak.org}
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */
class login_forgot_password_form extends moodleform {

    /**
     * Define the forgot password form.
     */
    function definition() {

        $mform    = $this->_form;
        $mform->setDisableShortforms(true);

        // Hook for plugins to extend form definition.
        core_login_extend_forgot_password_form($mform);

        $mform->addElement('header', 'searchbyemail', get_string('searchbyemail'), '');

        // This page is rendered for unauthenticated users, so user_edit_map_field_purpose()
        // returns an empty purpose and the fields would carry no autocomplete attribute.
        // Browsers (notably Edge) then guess the field purpose and cross-fill the adjacent
        // username/email field when a value is picked from the autofill dropdown. Declare
        // the W3C input purposes explicitly so each field autofills individually.

        // Each input is arranged with its own search button in a form group, so they are
        // rendered side by side on the same row with the button to the right of the input.
        // The group is created with appendName=false to keep the member element names flat
        // (email, username, submitbuttonemail, ...), so the existing processing code in
        // core_login_process_password_reset_request() keeps working unchanged.
        $submitlabel = get_string('search');

        $searchgroup = array();
        // The email input must stay narrow enough to share the row with its search button.
        // Inside the group the input is a flex child and its width follows the size attribute
        // (see the ".d-flex > .form-control" override in theme/boost), while the login layout
        // fixes the form column at ~500px. The size attribute is kept small enough (22) for the
        // input plus the button to fit on the same row within the 75% element column.
        $searchgroup[] = $mform->createElement('text', 'email', '', 'maxlength="100" size="22" autocomplete="email" ');
        $mform->setType('email', PARAM_RAW_TRIMMED);
        $searchgroup[] = $mform->createElement('submit', 'submitbuttonemail', $submitlabel);
        $mform->addGroup($searchgroup, 'emailgroup', get_string('email'), ' ', false);

        $mform->addElement('header', 'searchbyusername', get_string('searchbyusername'), '');

        $searchgroup = array();
        $searchgroup[] = $mform->createElement('text', 'username', '', 'size="22" autocomplete="username" ');
        $mform->setType('username', PARAM_RAW);
        $searchgroup[] = $mform->createElement('submit', 'submitbuttonusername', $submitlabel);
        $mform->addGroup($searchgroup, 'usernamegroup', get_string('username'), ' ', false);
    }

    /**
     * Validate user input from the forgot password form.
     * @param array $data array of submitted form fields.
     * @param array $files submitted with the form.
     * @return array errors occuring during validation.
     */
    function validation($data, $files) {

        $errors = parent::validation($data, $files);

        // Extend validation for any form extensions from plugins.
        $errors = array_merge($errors, core_login_validate_extend_forgot_password_form($data));

        $errors += core_login_validate_forgot_password_data($data);

        // The username and email fields are rendered inside groups so that their search
        // buttons sit on the same row, to the right of the input. The validators above
        // key the errors by the raw field names, but the form can only display errors
        // that are keyed by a top level element name, so re-key them to the group names.
        $fieldtogroup = array('username' => 'usernamegroup', 'email' => 'emailgroup');
        foreach ($errors as $field => $message) {
            if (isset($fieldtogroup[$field])) {
                $errors[$fieldtogroup[$field]] = $message;
                unset($errors[$field]);
            }
        }

        return $errors;
    }

}