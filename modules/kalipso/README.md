Kalipso is a graphical user interface based on Nodejs. To create a colorful interface
in the command-line, Kalipso uses two javascript libraries: blessed and blessed-contrib.

#Kalipso architecture
There is so-called 'screen' is created every time Kalipso is run. Kalipso fills the screen with
widgets (box, table, bar, tree, etc.) where all necessary information is displayed.

For each type of the widget, there is a file in the folder 'lib_widgets'. Each widget, except the listbar
(which has no setData), has 4 basic functionalities:
(i) show - display the widget on the screen,
(ii) hide - hide the widget on the screen,
(iii) focus - focus on the widget on the screen,
(iv) setData - put data inside the widget.

Other functions shown in the files of 'kalipso_widgets' are mostly responsible for retrieving data from the
Redis database and formatting the data to be put in the widget.

All widgets needed in Kalipso are initialized in *kalipso_widgets/screen.js*, and all the keypresses are captured there as well.
The main execution file is *kalipso.js*: libraries are imported and main screen is initialized.
Kalipso consists of a main page and hotkeys.

## Kalipso main page
Kalipso main page consists of:

- tree widget (*profile_tws.js*, *lib_widgets/tree.js*) -  a widget that displays all profiles and
 their timewindows.
- timeline (*timeline.js*) - a table that displays the timeline of the selected profile and timewindow.
- IP info (*ipinfo.js*) - a table that displays information about the selected IP.
- evidence box (*evidence.js*) - a box that diplays all the evidences presented in the timewindow.
- listbar with shortcuts (*lib_widgets/listbar.js*)- a listbar with all the shortcuts for the hotkeys.

## Kalipso hotkeys
Kalipso has a lot of hotkeys:
- h (*help.js*) - help for hotkeys
- e (*kalipso_connect_listtable_gauge.js*)  - src ports when the IP of the profile acts as client.
 Total flows, packets and bytes going IN a specific source port.
- d (*kalipso_connect_listtable_gauge.js*) - dst IPs when the IP of the profile acts as client.
Total flows, packets and bytes going TO a specific dst IP.
- r (*kalipso_connect_listtable_gauge.js*) - dst ports when the IP of the profile as server.
Total flows, packets and bytes going TO a specific dst port.
- p (*kalipso_connect_listtable_gauge.js*) - dst ports when the IP of the profile acted as client.
 Total flows, packets and bytes going TO a specific dst port.
- t  (*kalipso_connect_listtable_gauge.js*) - dst ports when the IP of the profile acted  as client.
The amount of connections to a dst IP on a specific port
- i (*outtuples.js*) - outTuples ‘IP-port-protocol’combined together with outTuples
 Behavioral letters, DNS resolution  of the IP, ASN, geo country and
 Virus Total summary.
- y (*intuples.js*) - inTuples ‘IP-port-protocol’combined together with inTuples
Behavioral letters, DNS resolution  of the IP, ASN,
geo country and Virus Total summary.
- z (*profile_evidences.js*) - evidences from all timewindows in the selected profile.
- o (*screen.js*) - manually update the tree with profiles and timewindows. Default is 2 minutes.
- q (*screen.js*) - exit Kalipso
- ESC (*screen.js*) - exit the hotkey and go back to the main page

## Setup
Install required NPM packages `npm install` and then start it up `npm run start`.
