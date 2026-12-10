# ZAP Scanning Report

ZAP by [Checkmarx](https://checkmarx.com/).


## Summary of Alerts

| Risk Level | Number of Alerts |
| --- | --- |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Informational | 3 |




## Insights

| Level | Reason | Site | Description | Statistic |
| --- | --- | --- | --- | --- |
| Low | Warning |  | ZAP errors logged - see the zap.log file for details | 13    |
| Info | Informational |  | Percentage of network failures | 53 % |
| Info | Informational | https://secure:8000 | Percentage of responses with status code 2xx | 58 % |
| Info | Informational | https://secure:8000 | Percentage of responses with status code 4xx | 41 % |
| Info | Informational | https://secure:8000 | Percentage of endpoints with content type text/css | 10 % |
| Info | Informational | https://secure:8000 | Percentage of endpoints with content type text/html | 90 % |
| Info | Informational | https://secure:8000 | Percentage of endpoints with method GET | 80 % |
| Info | Informational | https://secure:8000 | Percentage of endpoints with method POST | 20 % |
| Info | Informational | https://secure:8000 | Count of total endpoints | 10    |
| Info | Informational | https://secure:8000 | Percentage of slow responses | 8 % |







## Alerts

| Name | Risk Level | Number of Instances |
| --- | --- | --- |
| Authentication Request Identified | Informational | 1 |
| Re-examine Cache-control Directives | Informational | 5 |
| Session Management Response Identified | Informational | 4 |




## Alert Detail



### [ Authentication Request Identified ](https://www.zaproxy.org/docs/alerts/10111/)



##### Informational (High)

### Description

The given request has been identified as an authentication request. The 'Other Info' field contains a set of key=value lines which identify any relevant fields. If the request is in a context which has an Authentication Method set to "Auto-Detect" then this rule will change the authentication to match the request identified.

* URL: https://secure:8000/login
  * Node Name: `https://secure:8000/login ()(csrf_token,password,username)`
  * Method: `POST`
  * Parameter: `username`
  * Attack: ``
  * Evidence: `password`
  * Other Info: `userParam=username
userValue=ZAP
passwordParam=password
referer=https://secure:8000/login
csrfToken=csrf_token`


Instances: 1

### Solution

This is an informational alert rather than a vulnerability and so there is nothing to fix.

### Reference


* [ https://www.zaproxy.org/docs/desktop/addons/authentication-helper/auth-req-id/ ](https://www.zaproxy.org/docs/desktop/addons/authentication-helper/auth-req-id/)



#### Source ID: 3

### [ Re-examine Cache-control Directives ](https://www.zaproxy.org/docs/alerts/10015/)



##### Informational (Low)

### Description

The cache-control header has not been set properly or is missing, allowing the browser and proxies to cache content. For static assets like css, js, or image files this might be intended, however, the resources should be reviewed to ensure that no sensitive content will be cached.

* URL: https://secure:8000
  * Node Name: `https://secure:8000`
  * Method: `GET`
  * Parameter: `cache-control`
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: https://secure:8000/
  * Node Name: `https://secure:8000/`
  * Method: `GET`
  * Parameter: `cache-control`
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: https://secure:8000/comments
  * Node Name: `https://secure:8000/comments`
  * Method: `GET`
  * Parameter: `cache-control`
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: https://secure:8000/login
  * Node Name: `https://secure:8000/login`
  * Method: `GET`
  * Parameter: `cache-control`
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: https://secure:8000/register
  * Node Name: `https://secure:8000/register`
  * Method: `GET`
  * Parameter: `cache-control`
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``


Instances: 5

### Solution

For secure content, ensure the cache-control HTTP header is set with "no-cache, no-store, must-revalidate". If an asset should be cached consider setting the directives "public, max-age, immutable".

### Reference


* [ https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#web-content-caching ](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html#web-content-caching)
* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control)
* [ https://grayduck.mn/2021/09/13/cache-control-recommendations/ ](https://grayduck.mn/2021/09/13/cache-control-recommendations/)


#### CWE Id: [ 525 ](https://cwe.mitre.org/data/definitions/525.html)


#### WASC Id: 13

#### Source ID: 3

### [ Session Management Response Identified ](https://www.zaproxy.org/docs/alerts/10112/)



##### Informational (Medium)

### Description

The given response has been identified as containing a session management token. The 'Other Info' field contains a set of header tokens that can be used in the Header Based Session Management Method. If the request is in a context which has a Session Management Method set to "Auto-Detect" then this rule will change the session management to use the tokens identified.

* URL: https://secure:8000/register
  * Node Name: `https://secure:8000/register`
  * Method: `GET`
  * Parameter: `__Host-session`
  * Attack: ``
  * Evidence: `__Host-session`
  * Other Info: `cookie:__Host-session`
* URL: https://secure:8000/login
  * Node Name: `https://secure:8000/login ()(csrf_token,password,username)`
  * Method: `POST`
  * Parameter: `__Host-session`
  * Attack: ``
  * Evidence: `__Host-session`
  * Other Info: `cookie:__Host-session`
* URL: https://secure:8000/register
  * Node Name: `https://secure:8000/register ()(csrf_token,password,username)`
  * Method: `POST`
  * Parameter: `__Host-session`
  * Attack: ``
  * Evidence: `__Host-session`
  * Other Info: `cookie:__Host-session`
* URL: https://secure:8000/login
  * Node Name: `https://secure:8000/login ()(csrf_token,password,username)`
  * Method: `POST`
  * Parameter: `__Host-session`
  * Attack: ``
  * Evidence: `__Host-session`
  * Other Info: `cookie:__Host-session`


Instances: 4

### Solution

This is an informational alert rather than a vulnerability and so there is nothing to fix.

### Reference


* [ https://www.zaproxy.org/docs/desktop/addons/authentication-helper/session-mgmt-id/ ](https://www.zaproxy.org/docs/desktop/addons/authentication-helper/session-mgmt-id/)



#### Source ID: 3


