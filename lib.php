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
 *
 * Login library file of login/password related Moodle functions.
 *
 * @package    core
 * @subpackage lib
 * @copyright  Catalyst IT
 * @copyright  Peter Bulmer
 * @license    http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

defined('MOODLE_INTERNAL') || die();

define('PWRESET_STATUS_NOEMAILSENT', 1);
define('PWRESET_STATUS_TOKENSENT', 2);
define('PWRESET_STATUS_OTHEREMAILSENT', 3);
define('PWRESET_STATUS_ALREADYSENT', 4);

/**
 * Append a diagnostic line to the password reset log file.
 *
 * Every password reset request that never sent a reset email is recorded here,
 * together with the submitted identifiers, the matched user (when found) and the
 * reason why the reset email was not sent.
 *
 * The log file defaults to {dataroot}/password_reset.log and can be relocated by
 * setting $CFG->passwordresetlogfile.
 *
 * @param string        $username submitted username
 * @param string        $email    submitted email
 * @param stdClass|null $user     matched user record or null when no user was found
 * @param string        $cause    short code describing why no reset email was sent
 * @param array         $extra    additional key => value pairs to record
 */
function core_login_log_password_reset($username, $email, $user, $cause, $extra = array()) {
    global $CFG;

    $logfile = !empty($CFG->passwordresetlogfile) ? $CFG->passwordresetlogfile : $CFG->dataroot . '/password_reset.log';

    // Map each short cause code to a human readable scenario description so that a single
    // log line can be read directly. Unknown codes fall back to the raw cause string.
    $causedata = array(
        'emptyinput' => array(
            'description' => '用户名和邮箱均未填写，流程直接抛错',
            'scenario' => 'via-web-form; reason=none',
        ),
        'auth_noreset' => array(
            'description' => '用户存在且已确认，但认证插件不支持本地密码重置（或认证被禁用/用户无权改密），未发送 reset 邮件',
            'scenario' => 'auth-plugin-cannot-reset',
        ),
        'infoemailssent' => array(
            'description' => '认证插件不支持密码重置，改发了密码变更说明邮件（password change info email），未发送 reset 邮件',
            'scenario' => 'auth-plugin-cannot-reset; info-email-sent',
        ),
        'infoemailfailed' => array(
            'description' => '认证插件不支持密码重置，且密码变更说明邮件发送失败，流程抛错',
            'scenario' => 'auth-plugin-cannot-reset; info-email-failed',
        ),
        'alreadysent' => array(
            'description' => '已有有效的重置记录且已重发过（30分钟内第2次重发），本次不再发送',
            'scenario' => 'existing-valid-reset; already-re-requested',
        ),
        'sendfailed' => array(
            'description' => 'reset 邮件调用 email_to_user() 返回 false，实际未能发送，流程抛错',
            'scenario' => 'email_dispatcher_return_false',
        ),
        'protectusernames' => array(
            'description' => '已开启 protectusernames 隐私保护模式，页面统一提示不区分结果，此处记录底层真实结果',
            'scenario' => 'protectusernames-enabled',
        ),
        'usernotfound' => array(
            'description' => '按邮箱或用户名均未找到匹配用户，未发送 reset 邮件',
            'scenario' => 'user-not-found',
        ),
        'usernooemail' => array(
            'description' => '用户存在但没有设置邮箱地址，无法发送 reset 邮件',
            'scenario' => 'user-has-no-email',
        ),
        'notconfirmed' => array(
            'description' => '用户存在但账号未确认（confirmed=0），未发送 reset 邮件',
            'scenario' => 'user-not-confirmed',
        ),
        'tokensent' => array(
            'description' => 'reset 邮件实际发送成功（email_to_user 返回 true）',
            'scenario' => 'reset-email-sent',
        ),
    );

    $record = array(
        'time' => date('Y-m-d H:i:s'),
        'remoteaddr' => getremoteaddr(),
        'submitted_username' => $username === null ? '' : $username,
        'submitted_email' => $email === null ? '' : $email,
        'cause' => $cause,
        'description' => isset($causedata[$cause]['description']) ? $causedata[$cause]['description'] : $cause,
        'scenario' => isset($causedata[$cause]['scenario']) ? $causedata[$cause]['scenario'] : $cause,
    );

    if (!empty($user)) {
        $record['userid'] = $user->id;
        $record['username'] = $user->username;
        $record['email'] = $user->email;
        $record['auth'] = $user->auth;
        $record['confirmed'] = $user->confirmed;
        $record['emailconfirmed'] = isset($user->emailconfirmed) ? $user->emailconfirmed : null;
        $record['suspended'] = $user->suspended;
        $record['deleted'] = $user->deleted;
    }

    $record = array_merge($record, $extra);

    $logdir = dirname($logfile);
    if (!is_dir($logdir)) {
        try {
            make_writable_directory($logdir);
        } catch (\Throwable $e) {
            // Ignore, we will still attempt to append to the file below.
        }
    }

    $json = json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $line = $json . PHP_EOL;
    @file_put_contents($logfile, $line, FILE_APPEND | LOCK_EX);
}

/**
 *  Processes a user's request to set a new password in the event they forgot the old one.
 *  If no user identifier has been supplied, it displays a form where they can submit their identifier.
 *  Where they have supplied identifier, the function will check their status, and send email as appropriate.
 */
function core_login_process_password_reset_request() {
    global $OUTPUT, $PAGE;
    $mform = new login_forgot_password_form();

    if ($mform->is_cancelled()) {
        redirect(get_login_url());

    } else if ($data = $mform->get_data()) {

        $username = !empty($data->username) ? $data->username : '';
        $email = !empty($data->email) ? $data->email : '';
        list($status, $notice, $url) = core_login_process_password_reset($username, $email);

        // Plugins can perform post forgot password actions once data has been validated.
        core_login_post_forgot_password_requests($data);

        // Any email has now been sent.
        // Next display results to requesting user if settings permit.
        echo $OUTPUT->header();
        notice($notice, $url);
        die; // Never reached.
    }

    // DISPLAY FORM.

    echo $OUTPUT->header();
    echo $OUTPUT->box(get_string('passwordforgotteninstructions2'), 'generalbox boxwidthnormal boxaligncenter');
    $mform->display();

    echo $OUTPUT->footer();
}

/**
 * Process the password reset for the given user (via username or email).
 *
 * @param  string $username the user name
 * @param  string $email    the user email
 * @return array an array containing fields indicating the reset status, a info notice and redirect URL.
 * @since  Moodle 3.4
 */
function core_login_process_password_reset($username, $email) {
    global $CFG, $DB;

    if (empty($username) && empty($email)) {
        core_login_log_password_reset('', '', null, 'emptyinput');
        throw new \moodle_exception('cannotmailconfirm');
    }

    // Next find the user account in the database which the requesting user claims to own.
    // The email field value takes priority, falling back to the username field when there is no match.
    // A username may itself be an email address (e.g. SSO accounts created with the email as the
    // username). When the username lookup fails and the username value looks like an email address,
    // it is also tried as an email lookup.

    // Try to load the user record based on email address. This is tricky because:
    // 1/ the email is not guaranteed to be unique - TODO: send email with all usernames to select the account for pw reset
    // 2/ mailbox may be case sensitive, the email domain is case insensitive - let's pretend it is all case-insensitive.
    //
    // The case-insensitive + accent-sensitive search may be expensive as some DBs such as MySQL cannot use the
    // index in that case. For that reason, we first perform accent-insensitive search in a subselect for potential
    // candidates (which can use the index) and only then perform the additional accent-sensitive search on this
    // limited set of records in the outer select.
    $sql = "SELECT *
              FROM {user}
             WHERE " . $DB->sql_equal('email', ':email1', false, true) . "
               AND id IN (SELECT id
                            FROM {user}
                           WHERE mnethostid = :mnethostid
                             AND deleted = 0
                             AND suspended = 0
                             AND " . $DB->sql_equal('email', ':email2', false, false) . ")";

    // 1/ The email field value takes priority.
    $user = null;
    if (!empty($email)) {
        $params = array(
            'email1' => $email,
            'email2' => $email,
            'mnethostid' => $CFG->mnet_localhost_id,
        );
        $user = $DB->get_record_sql($sql, $params, IGNORE_MULTIPLE);
    }

    // 2/ Fall back to the username field.
    if (empty($user) && !empty($username)) {
        // 2a/ Try the value as an actual username first (the username may be an email-formatted string).
        $username = core_text::strtolower($username); // Mimic the login page process.
        $userparams = array('username' => $username, 'mnethostid' => $CFG->mnet_localhost_id, 'deleted' => 0, 'suspended' => 0);
        $user = $DB->get_record('user', $userparams);

        // 2b/ If the username could not be found and it looks like an email address, try it as an
        //     email lookup as well. This covers users who entered their email in the username box.
        if (empty($user) && validate_email($username)) {
            $params = array(
                'email1' => $username,
                'email2' => $username,
                'mnethostid' => $CFG->mnet_localhost_id,
            );
            $user = $DB->get_record_sql($sql, $params, IGNORE_MULTIPLE);
        }
    }

    // Target user details have now been identified, or we know that there is no such account.
    // Send email address to account's email address if appropriate.
    $pwresetstatus = PWRESET_STATUS_NOEMAILSENT;
    if ($user and !empty($user->confirmed)) {
        $systemcontext = context_system::instance();

        $userauth = get_auth_plugin($user->auth);
        if (!$userauth->can_reset_password() or !is_enabled_auth($user->auth)
          or !has_capability('moodle/user:changeownpassword', $systemcontext, $user->id)) {
            // The user's auth plugin cannot reset the password locally, so no reset email will be
            // sent. Only a password change info email may be produced. Log the exact blocking reason.
            core_login_log_password_reset($username, $email, $user, 'auth_noreset', array(
                'canresetpassword' => $userauth->can_reset_password() ? 1 : 0,
                'authenabled' => is_enabled_auth($user->auth) ? 1 : 0,
                'canchangeownpassword' => has_capability('moodle/user:changeownpassword', $systemcontext, $user->id) ? 1 : 0,
            ));
            if (send_password_change_info($user)) {
                $pwresetstatus = PWRESET_STATUS_OTHEREMAILSENT;
                // A password change info email was sent, but no reset email happened.
                core_login_log_password_reset($username, $email, $user, 'infoemailssent', array('pwresetstatus' => $pwresetstatus));
            } else {
                core_login_log_password_reset($username, $email, $user, 'infoemailfailed');
                throw new \moodle_exception('cannotmailconfirm');
            }
        } else {
            // The account the requesting user claims to be is entitled to change their password.
            // Next, check if they have an existing password reset in progress.
            $resetinprogress = $DB->get_record('user_password_resets', array('userid' => $user->id));
            if (empty($resetinprogress)) {
                // Completely new reset request - common case.
                $resetrecord = core_login_generate_password_reset($user);
                $sendemail = true;
            } else if ($resetinprogress->timerequested < (time() - $CFG->pwresettime)) {
                // Preexisting, but expired request - delete old record & create new one.
                // Uncommon case - expired requests are cleaned up by cron.
                $DB->delete_records('user_password_resets', array('id' => $resetinprogress->id));
                $resetrecord = core_login_generate_password_reset($user);
                $sendemail = true;
            } else if (empty($resetinprogress->timererequested)) {
                // Preexisting, valid request. This is the first time user has re-requested the reset.
                // Re-sending the same email once can actually help in certain circumstances
                // eg by reducing the delay caused by greylisting.
                $resetinprogress->timererequested = time();
                $DB->update_record('user_password_resets', $resetinprogress);
                $resetrecord = $resetinprogress;
                $sendemail = true;
            } else {
                // Preexisting, valid request. User has already re-requested email.
                $pwresetstatus = PWRESET_STATUS_ALREADYSENT;
                $sendemail = false;
                // No email will be sent: an earlier reset email for this user is still valid and a
                // re-request already happened within the current window.
                core_login_log_password_reset($username, $email, $user, 'alreadysent', array(
                    'pwresetstatus' => $pwresetstatus,
                    'timerequested' => $resetinprogress->timerequested,
                    'timererequested' => $resetinprogress->timererequested,
                    'pwresettime' => $CFG->pwresettime,
                ));
            }

            if ($sendemail) {
                $sendresult = send_password_change_confirmation_email($user, $resetrecord);
                if ($sendresult) {
                    $pwresetstatus = PWRESET_STATUS_TOKENSENT;
                    // The reset email was actually dispatched by email_to_user().
                    core_login_log_password_reset($username, $email, $user, 'tokensent', array(
                        'pwresetstatus' => $pwresetstatus,
                        'resetrecordid' => isset($resetrecord->id) ? $resetrecord->id : null,
                    ));
                } else {
                    // The reset email could not be dispatched (email_to_user returned false).
                    core_login_log_password_reset($username, $email, $user, 'sendfailed', array(
                        'resetrecordid' => isset($resetrecord->id) ? $resetrecord->id : null,
                    ));
                    throw new \moodle_exception('cannotmailconfirm');
                }
            }
        }
    }

    $url = $CFG->wwwroot.'/index.php';
    if (!empty($CFG->protectusernames)) {
        // Neither confirm, nor deny existance of any username or email address in database.
        // Print general (non-commital) message.
        $status = 'emailpasswordconfirmmaybesent';
        $notice = get_string($status);
        // On purpose we cannot tell the user what happened, but a reset email may or may not have been
        // sent behind the scenes. Log the underlying outcome so it can be traced on the server.
        core_login_log_password_reset($username, $email, $user, 'protectusernames', array(
            'pwresetstatus' => $pwresetstatus,
            'userexists' => empty($user) ? 0 : 1,
        ));
    } else if (empty($user)) {
        // Protect usernames is off, and we couldn't find the user with details specified.
        // Print failure advice.
        $status = 'emailpasswordconfirmnotsent';
        $notice = get_string($status);
        $url = $CFG->wwwroot.'/forgot_password.php';
        // No matching user record - no reset email can be sent.
        core_login_log_password_reset($username, $email, null, 'usernotfound');
    } else if (empty($user->email)) {
        // User doesn't have an email set - can't send a password change confimation email.
        $status = 'emailpasswordconfirmnoemail';
        $notice = get_string($status);
        // No email address on the account - no reset email can be sent.
        core_login_log_password_reset($username, $email, $user, 'usernooemail');
    } else if ($pwresetstatus == PWRESET_STATUS_ALREADYSENT) {
        // User found, protectusernames is off, but user has already (re) requested a reset.
        // Don't send a 3rd reset email.
        $status = 'emailalreadysent';
        $notice = get_string($status);
    } else if ($pwresetstatus == PWRESET_STATUS_NOEMAILSENT) {
        // User found, protectusernames is off, but user is not confirmed.
        // Pretend we sent them an email.
        // This is a big usability problem - need to tell users why we didn't send them an email.
        // Obfuscate email address to protect privacy.
        $protectedemail = preg_replace('/([^@]*)@(.*)/', '******@$2', $user->email);
        $status = 'emailpasswordconfirmsent';
        $notice = get_string($status, '', $protectedemail);
        // Account is not confirmed - the reset email will NOT actually be sent.
        core_login_log_password_reset($username, $email, $user, 'notconfirmed');
    } else {
        // Confirm email sent. (Obfuscate email address to protect privacy).
        $protectedemail = preg_replace('/([^@]*)@(.*)/', '******@$2', $user->email);
        // This is a small usability problem - may be obfuscating the email address which the user has just supplied.
        $status = 'emailresetconfirmsent';
        $notice = get_string($status, '', $protectedemail);
    }
    return array($status, $notice, $url);
}

/**
 * This function processes a user's submitted token to validate the request to set a new password.
 * If the user's token is validated, they are prompted to set a new password.
 * @param string $token the one-use identifier which should verify the password reset request as being valid.
 * @return void
 */
function core_login_process_password_set($token) {
    global $DB, $CFG, $OUTPUT, $PAGE, $SESSION;
    require_once($CFG->dirroot.'/user/lib.php');

    $pwresettime = isset($CFG->pwresettime) ? $CFG->pwresettime : 1800;
    $sql = "SELECT u.*, upr.token, upr.timerequested, upr.id as tokenid
              FROM {user} u
              JOIN {user_password_resets} upr ON upr.userid = u.id
             WHERE upr.token = ?";
    $user = $DB->get_record_sql($sql, array($token));

    $forgotpasswordurl = "{$CFG->wwwroot}/login/forgot_password.php";
    if (empty($user) or ($user->timerequested < (time() - $pwresettime - DAYSECS))) {
        // There is no valid reset request record - not even a recently expired one.
        // (suspicious)
        // Direct the user to the forgot password page to request a password reset.
        echo $OUTPUT->header();
        notice(get_string('noresetrecord'), $forgotpasswordurl);
        die; // Never reached.
    }
    if ($user->timerequested < (time() - $pwresettime)) {
        // There is a reset record, but it's expired.
        // Direct the user to the forgot password page to request a password reset.
        $pwresetmins = floor($pwresettime / MINSECS);
        echo $OUTPUT->header();
        notice(get_string('resetrecordexpired', '', $pwresetmins), $forgotpasswordurl);
        die; // Never reached.
    }

    if ($user->auth === 'nologin' or !is_enabled_auth($user->auth)) {
        // Bad luck - user is not able to login, do not let them set password.
        echo $OUTPUT->header();
        throw new \moodle_exception('forgotteninvalidurl');
        die; // Never reached.
    }

    // Check this isn't guest user.
    if (isguestuser($user)) {
        throw new \moodle_exception('cannotresetguestpwd');
    }

    // Token is correct, and unexpired.
    $mform = new login_set_password_form(null, $user);
    $data = $mform->get_data();
    if (empty($data)) {
        // User hasn't submitted form, they got here directly from email link.
        // Next, display the form.
        $setdata = new stdClass();
        $setdata->username = $user->username;
        $setdata->username2 = $user->username;
        $setdata->token = $user->token;
        $mform->set_data($setdata);
        echo $OUTPUT->header();
        echo $OUTPUT->box(get_string('setpasswordinstructions'), 'generalbox boxwidthnormal boxaligncenter');
        $mform->display();
        echo $OUTPUT->footer();
        return;
    } else {
        // User has submitted form.
        // Delete this token so it can't be used again.
        $DB->delete_records('user_password_resets', array('id' => $user->tokenid));
        $userauth = get_auth_plugin($user->auth);
        if (!$userauth->user_update_password($user, $data->password)) {
            throw new \moodle_exception('errorpasswordupdate', 'auth');
        }
        user_add_password_history($user->id, $data->password);
        if (!empty($CFG->passwordchangelogout) || !empty($data->logoutothersessions)) {
            \core\session\manager::destroy_user_sessions($user->id, session_id());
        }
        // Reset login lockout (if present) before a new password is set.
        login_unlock_account($user);
        // Clear any requirement to change passwords.
        unset_user_preference('auth_forcepasswordchange', $user);
        unset_user_preference('create_password', $user);

        if (!empty($user->lang)) {
            // Unset previous session language - use user preference instead.
            unset($SESSION->lang);
        }
        complete_user_login($user); // Triggers the login event.

        \core\session\manager::apply_concurrent_login_limit($user->id, session_id());

        $urltogo = core_login_get_return_url();
        unset($SESSION->wantsurl);

        // Plugins can perform post set password actions once data has been validated.
        core_login_post_set_password_requests($data, $user);

        redirect($urltogo, get_string('passwordset'), 1);
    }
}

/** Create a new record in the database to track a new password set request for user.
 * @param object $user the user record, the requester would like a new password set for.
 * @return record created.
 */
function core_login_generate_password_reset ($user) {
    global $DB;
    $resetrecord = new stdClass();
    $resetrecord->timerequested = time();
    $resetrecord->userid = $user->id;
    $resetrecord->token = random_string(32);
    $resetrecord->id = $DB->insert_record('user_password_resets', $resetrecord);
    return $resetrecord;
}

/**  Determine where a user should be redirected after they have been logged in.
 * @return string url the user should be redirected to.
 */
function core_login_get_return_url() {
    global $CFG, $SESSION, $USER;
    // Prepare redirection.
    if (user_not_fully_set_up($USER, true)) {
        $urltogo = $CFG->wwwroot.'/user/edit.php';
        // We don't delete $SESSION->wantsurl yet, so we get there later.

    } else if (isset($SESSION->wantsurl) and (strpos($SESSION->wantsurl, $CFG->wwwroot) === 0
            or strpos($SESSION->wantsurl, str_replace('http://', 'https://', $CFG->wwwroot)) === 0)) {
        $urltogo = $SESSION->wantsurl;    // Because it's an address in this site.
        unset($SESSION->wantsurl);
    } else {
        // No wantsurl stored or external - go to homepage.
        $urltogo = $CFG->wwwroot.'/';
        unset($SESSION->wantsurl);
    }

    // If the url to go to is the same as the site page, check for default homepage.
    if ($urltogo == ($CFG->wwwroot . '/')) {
        $homepage = get_home_page();
        // Go to my-moodle page instead of site homepage if defaulthomepage set to homepage_my.
        if ($homepage === HOMEPAGE_MY && !isguestuser()) {
            if ($urltogo == $CFG->wwwroot or $urltogo == $CFG->wwwroot.'/' or $urltogo == $CFG->wwwroot.'/index.php') {
                $urltogo = $CFG->wwwroot.'/my/';
            }
        }
        if ($homepage === HOMEPAGE_MYCOURSES && !isguestuser()) {
            if ($urltogo == $CFG->wwwroot or $urltogo == $CFG->wwwroot.'/' or $urltogo == $CFG->wwwroot.'/index.php') {
                $urltogo = $CFG->wwwroot.'/my/courses.php';
            }
        }
        if ($homepage === HOMEPAGE_URL) {
            $urltogo = (string) get_default_home_page_url();
        }
    }
    return $urltogo;
}

/**
 * Validates the forgot password form data.
 *
 * This is used by the forgot_password_form and by the core_auth_request_password_rest WS.
 * @param  array $data array containing the data to be validated (email and username)
 * @return array array of errors compatible with mform
 * @since  Moodle 3.4
 */
function core_login_validate_forgot_password_data($data) {
    global $CFG, $DB;

    $errors = array();

    if (!empty($data['username']) && !empty($data['email'])) {
        // Both fields were provided: allow them, the lookup falls back to the username
        // when the email does not match an account (see core_login_process_password_reset()).
        if (!validate_email($data['email'])) {
            $errors['email'] = get_string('invalidemail');
        }
    } else if (empty($data['username']) and empty($data['email'])) {
        $errors['username'] = get_string('usernameoremail');
        $errors['email']    = get_string('usernameoremail');

    } else if (!empty($data['email'])) {
        if (!validate_email($data['email'])) {
            $errors['email'] = get_string('invalidemail');

        } else {
            try {
                $user = get_complete_user_data('email', $data['email'], null, true);
                if (empty($user->confirmed)) {
                    send_confirmation_email($user);
                    if (empty($CFG->protectusernames)) {
                        $errors['email'] = get_string('confirmednot');
                    }
                }
            } catch (dml_missing_record_exception $missingexception) {
                // User not found. Show error when $CFG->protectusernames is turned off.
                if (empty($CFG->protectusernames)) {
                    $errors['email'] = get_string('emailnotfound');
                }
            } catch (dml_multiple_records_exception $multipleexception) {
                // Multiple records found. Ask the user to enter a username instead.
                if (empty($CFG->protectusernames)) {
                    $errors['email'] = get_string('forgottenduplicate');
                }
            }
        }

    } else {
        // When only the username is provided, try it as a username first.
        $user = get_complete_user_data('username', $data['username']);
        if ($user) {
            if (empty($user->confirmed)) {
                send_confirmation_email($user);
                if (empty($CFG->protectusernames)) {
                    $errors['username'] = get_string('confirmednot');
                }
            }
        } else if (validate_email($data['username'])) {
            // The username lookup found no match and the value looks like an email address.
            // Fall back to an email lookup, matching the order used in core_login_process_password_reset().
            try {
                $user = get_complete_user_data('email', $data['username'], null, true);
                if (empty($user->confirmed)) {
                    send_confirmation_email($user);
                    if (empty($CFG->protectusernames)) {
                        $errors['username'] = get_string('confirmednot');
                    }
                }
            } catch (dml_missing_record_exception $missingexception) {
                // Not found as an email either, the generic check below reports it.
            } catch (dml_multiple_records_exception $multipleexception) {
                // Multiple accounts share this email, ask the user to enter a username instead.
                if (empty($CFG->protectusernames)) {
                    $errors['username'] = get_string('forgottenduplicate');
                }
            }
        }
        if (!$user and empty($CFG->protectusernames) and !isset($errors['username'])) {
            $errors['username'] = get_string('usernamenotfound');
        }
    }

    return $errors;
}

/**
 * Plugins can create pre sign up requests.
 */
function core_login_pre_signup_requests() {
    $callbacks = get_plugins_with_function('pre_signup_requests');
    foreach ($callbacks as $type => $plugins) {
        foreach ($plugins as $plugin => $pluginfunction) {
            $pluginfunction();
        }
    }
}

/**
 * Plugins can extend forms.
 */

 /** Inject form elements into change_password_form.
  * @param mform $mform the form to inject elements into.
  * @param stdClass $user the user object to use for context.
  */
function core_login_extend_change_password_form($mform, $user) {
    $callbacks = get_plugins_with_function('extend_change_password_form');
    foreach ($callbacks as $type => $plugins) {
        foreach ($plugins as $plugin => $pluginfunction) {
            $pluginfunction($mform, $user);
        }
    }
}

 /** Inject form elements into set_password_form.
  * @param mform $mform the form to inject elements into.
  * @param stdClass $user the user object to use for context.
  */
function core_login_extend_set_password_form($mform, $user) {
    $callbacks = get_plugins_with_function('extend_set_password_form');
    foreach ($callbacks as $type => $plugins) {
        foreach ($plugins as $plugin => $pluginfunction) {
            $pluginfunction($mform, $user);
        }
    }
}

 /** Inject form elements into forgot_password_form.
  * @param mform $mform the form to inject elements into.
  */
function core_login_extend_forgot_password_form($mform) {
    $callbacks = get_plugins_with_function('extend_forgot_password_form');
    foreach ($callbacks as $type => $plugins) {
        foreach ($plugins as $plugin => $pluginfunction) {
            $pluginfunction($mform);
        }
    }
}

 /** Inject form elements into signup_form.
  * @param mform $mform the form to inject elements into.
  */
function core_login_extend_signup_form($mform) {
    $callbacks = get_plugins_with_function('extend_signup_form');
    foreach ($callbacks as $type => $plugins) {
        foreach ($plugins as $plugin => $pluginfunction) {
            $pluginfunction($mform);
        }
    }
}

/**
 * Plugins can add additional validation to forms.
 */

/** Inject validation into change_password_form.
 * @param array $data the data array from submitted form values.
 * @param stdClass $user the user object to use for context.
 * @return array $errors the updated array of errors from validation.
 */
function core_login_validate_extend_change_password_form($data, $user) {
    $pluginsfunction = get_plugins_with_function('validate_extend_change_password_form');
    $errors = array();
    foreach ($pluginsfunction as $plugintype => $plugins) {
        foreach ($plugins as $pluginfunction) {
            $pluginerrors = $pluginfunction($data, $user);
            $errors = array_merge($errors, $pluginerrors);
        }
    }
    return $errors;
}

/** Inject validation into set_password_form.
 * @param array $data the data array from submitted form values.
 * @param stdClass $user the user object to use for context.
 * @return array $errors the updated array of errors from validation.
 */
function core_login_validate_extend_set_password_form($data, $user) {
    $pluginsfunction = get_plugins_with_function('validate_extend_set_password_form');
    $errors = array();
    foreach ($pluginsfunction as $plugintype => $plugins) {
        foreach ($plugins as $pluginfunction) {
            $pluginerrors = $pluginfunction($data, $user);
            $errors = array_merge($errors, $pluginerrors);
        }
    }
    return $errors;
}

/** Inject validation into forgot_password_form.
 * @param array $data the data array from submitted form values.
 * @return array $errors the updated array of errors from validation.
 */
function core_login_validate_extend_forgot_password_form($data) {
    $pluginsfunction = get_plugins_with_function('validate_extend_forgot_password_form');
    $errors = array();
    foreach ($pluginsfunction as $plugintype => $plugins) {
        foreach ($plugins as $pluginfunction) {
            $pluginerrors = $pluginfunction($data);
            $errors = array_merge($errors, $pluginerrors);
        }
    }
    return $errors;
}

/** Inject validation into signup_form.
 * @param array $data the data array from submitted form values.
 * @return array $errors the updated array of errors from validation.
 */
function core_login_validate_extend_signup_form($data) {
    $pluginsfunction = get_plugins_with_function('validate_extend_signup_form');
    $errors = array();
    foreach ($pluginsfunction as $plugintype => $plugins) {
        foreach ($plugins as $pluginfunction) {
            $pluginerrors = $pluginfunction($data);
            $errors = array_merge($errors, $pluginerrors);
        }
    }
    return $errors;
}

/**
 * Plugins can perform post submission actions.
 */

/** Post change_password_form submission actions.
 * @param stdClass $data the data object from the submitted form.
 */
function core_login_post_change_password_requests($data) {
    $pluginsfunction = get_plugins_with_function('post_change_password_requests');
    foreach ($pluginsfunction as $plugintype => $plugins) {
        foreach ($plugins as $pluginfunction) {
            $pluginfunction($data);
        }
    }
}

/** Post set_password_form submission actions.
 * @param stdClass $data the data object from the submitted form.
 * @param stdClass $user the user object for set_password context.
 */
function core_login_post_set_password_requests($data, $user) {
    $pluginsfunction = get_plugins_with_function('post_set_password_requests');
    foreach ($pluginsfunction as $plugintype => $plugins) {
        foreach ($plugins as $pluginfunction) {
            $pluginfunction($data, $user);
        }
    }
}

/** Post forgot_password_form submission actions.
 * @param stdClass $data the data object from the submitted form.
 */
function core_login_post_forgot_password_requests($data) {
    $pluginsfunction = get_plugins_with_function('post_forgot_password_requests');
    foreach ($pluginsfunction as $plugintype => $plugins) {
        foreach ($plugins as $pluginfunction) {
            $pluginfunction($data);
        }
    }
}

/** Post signup_form submission actions.
 * @param stdClass $data the data object from the submitted form.
 */
function core_login_post_signup_requests($data) {
    $pluginsfunction = get_plugins_with_function('post_signup_requests');
    foreach ($pluginsfunction as $plugintype => $plugins) {
        foreach ($plugins as $pluginfunction) {
            $pluginfunction($data);
        }
    }
}