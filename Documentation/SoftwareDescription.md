# Software Description
QCVECheckReport tool is able to import Json CVECheck report and show it in a more readable format to let analysis of issues, look for a possible solution following link of CVE, print a full report on the screen and in PDF format to attach to release documentation.

## Graphical Interface
![Image](./MainWindow.png "Main window")
The main window present a file menu that has following items:

* Import SBOM CVE Check Report let opening of dialog for import SBOM CVE Report and associatd NVD Json Repo: \
![Image](./ImportSBOMCVEReport.png "Open Dialog")

* Import NVD Json Repo item let import a new version of NVD Json repo independently by a Json report \
![Image](./ImportNVDJsonRepo.png "Import NVD DB Dialog")

* Import CVE Check Report item let opening of dialog for importing a CVE report and associated NVD DB: \
![Image](./ImportCVEReport.png "Open Dialog")

* Import NVD DB item let import a new version of NVD DB independently by a Json report \
![Image](./ImportNVDDb.png "Import NVD DB Dialog")

* Options item let set application options \
![Image](./Options.png "Import NVD DB Dialog")

* Exit item let exit by QCVECheckReport application

After importing of Json Report, it's opened inside the MDI area.
Each report is shown in a different sub-window and is independent by any other.

![Image](./ImportedJson.png "Imported Json")

Report shown inside MDI Window is divided in following sections:
* General Information
* Summary
* Packages
* CVEs
* Ignored CVEs

## General Information
General information contains json report file name, owner of file and last date of modification
![Image](./CVEReportGeneralInformation.png "General Information")

## Summary
Summary section contains information about:
* Patched CVE: Already solved issues
* Unpatched CVE: Issues already present in the build
* Ignored CVE: Issues that have been ignored because it has been marked as ignorable
* Graph on the left shows unpatched CVE by Severity
* Graph on the right shows Packages with known CVEs

![Image](./CVEReportSummary.png "Report summary")

## Packages
Packages section contains information about packages affected by vulnerability issues
![Image](./CVEReportPackages.png "Packages")

## CVEs
CVEs section contains information about all CVEs of build and let filter them, 
analyze its severity, and follow the link that open the web page of NIST about selected CVE which may contain the patch to solve it too:

![Image](./CVEReportCVEs.png "CVEs")

NIST CVE web page "CVE-2024-45490 Detail":
![Image](./NVD-CVE-2024-45490.png "CVE-2024-45490")

## Ignored CVEs
Ignored CVEs section contains information about Ignored CVEs of build filter them, analyze its severity, and follow the link that open the web page of NIST about selected CVE which may contain the patch to solve it too:

![Image](./CVEReportIgnoredCVEs.png "Ignored CVEs")

## CVE Report Navigator
On the left of main window are present the buttons that let navigating of current CVE Report (as selected in the combo box on the top of menu).
Pressing a CVE navigator button, the report jumps directly to corresponding section:

![Image](./CVEReportNavigator.png "CVE Report Navigator")

## Export report
Pressing export report button on the left of main window, a MDI window is opened containing the full report in HTML format:

![Image](./HTMLReport.png "HTML Report")

And it may be saved in PDF format too:
![Image](./SavePDFReport.png "Save PDF Report")

Here an example of generated [PDF Report](./Report.pdf "PDF Report")

## Search CVEs
Search CVEs button open an MDI Window that contains information about CVEs contained inside last NVD DB of NIST imported alone or with Json report of generated build

![Image](./SearchCVEs.png "Search CVEs")

