/*!
   QCVECheckReport project

   @file: reportdata.cpp

   @author: Raffaele de Cicco <decicco.raffaele@gmail.com>

   @abstract:
   This tool is able to create a report to analyze CVE of a yocto build image using CVECheck json report and
   NVD CVE DB of NIST created by the same tool retriving information by https://www.nist.gov/

   @copyright: Copyright 2024 Raffaele de Cicco <decicco.raffaele@gmail.com>

   @legalese:
   Licensed under the General Public License, Version 3.0 (the "License");
   you may not use this file except in compliance with the License.
   See file gnu-gpl-v3.0.md or obtain a copy of the License at

       https://www.gnu.org/licenses/gpl-3.0.html

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
 */


#include "reportdata.h"
#include "DTO/issuedto.h"
#include "DTO/nvddto.h"
#include "DTO/packagedto.h"
#include "qsqlitemanager.h"
#include <QMessageBox>
#include <qfileinfo.h>

const QString NameWidth{"100"};
const QString LayerWidth{"100"};
const QString VersionWidth{"100"};
const QString NVDIDWidth{"80"};
const QString CVSSScoreWidth{"80"};
const QString VectorWidth{"100"};
const QString VectorStringWidth{"100"};
const QString SummaryWidth{"100"};

ReportData::ReportData(const QString reportFile, QSQLiteManager *sqlManager, QObject *parent)
    : QObject{parent}, reportName(reportFile), sqliteManager(sqlManager)
{
    LoadReportData();
}

ReportData::~ReportData()
{
}

void ReportData::LoadReportData()
{
    try
    {
        if (sqliteManager)
        {
            fullCVEReport = sqliteManager->getFullCVEReport(reportName);
            if (!CalculateSummary())
            {
                QMessageBox::critical(nullptr, tr("Summary Error"), tr("Processing of summary failed"));
            }
            packages = sqliteManager->getPackagesModel();
            cves = sqliteManager->getCVEsModel();
            ignoredCVEs = sqliteManager->getIgnoredCVEsModel();
        }
    }
    catch (...)
    {

    }
}

bool ReportData::CalculateSummary()
{
    try
    {
        if (fullCVEReport)
        {
            const CVEReportDTO& cveReportDTO = getFullCVEReport();
            for (auto& package : cveReportDTO.getPackages())
            {
                const PackageDTO* packageDTO = static_cast<const PackageDTO*>(package.get());
                if (packageDTO)
                {
                    if (packageDTO->getIssues().count() > 0)
                    {
                        for (auto& sharedIssueDTO : packageDTO->getIssues())
                        {
                            const IssueDTO* issueDTO = static_cast<const IssueDTO*>(sharedIssueDTO.get());
                            if (issueDTO)
                            {
                                const NVDDTO* nvdDTO = static_cast<const NVDDTO*>(issueDTO->getNVD().get());
                                if (nvdDTO)
                                {
                                    qint64 CVSS2Score = nvdDTO->getScoreV2().remove('.').toLongLong();
                                    qint64 CVSS3Score  = nvdDTO->getScoreV3().remove('.').toLongLong();
                                    qint64 CVSS4Score  = nvdDTO->getScoreV4().remove('.').toLongLong();

                                    QString status = issueDTO->getStatus();
                                    if (status == "Patched")
                                    {
                                        summary.packagesWithKnowenCVS.Patched++;
                                    }
                                    else if (status == "Unpatched")
                                    {
                                        summary.packagesWithKnowenCVS.Unpatched++;

                                        if (CVSS4Score >= 90)
                                        {
                                            summary.unpatchedCVEBySeverity.Critical++;
                                        }
                                        else if (CVSS4Score >= 70 && CVSS4Score < 90)
                                        {
                                            summary.unpatchedCVEBySeverity.High++;
                                        }
                                        else if (CVSS4Score >= 40 && CVSS4Score < 70)
                                        {
                                            summary.unpatchedCVEBySeverity.Medium++;
                                        }
                                        else if (CVSS4Score >= 1 && CVSS4Score < 40)
                                        {
                                            summary.unpatchedCVEBySeverity.Low++;
                                        }
                                        else if (CVSS4Score > 0 && CVSS4Score < 1)
                                        {
                                            summary.unpatchedCVEBySeverity.None++;
                                        }
                                        else if (CVSS3Score >= 90)
                                        {
                                            summary.unpatchedCVEBySeverity.Critical++;
                                        }
                                        else if (CVSS3Score >= 70 && CVSS3Score < 90)
                                        {
                                            summary.unpatchedCVEBySeverity.High++;
                                        }
                                        else if (CVSS3Score >= 40 && CVSS3Score < 70)
                                        {
                                            summary.unpatchedCVEBySeverity.Medium++;
                                        }
                                        else if (CVSS3Score >= 1 && CVSS3Score < 40)
                                        {
                                            summary.unpatchedCVEBySeverity.Low++;
                                        }
                                        else if (CVSS2Score >= 90)
                                        {
                                            summary.unpatchedCVEBySeverity.Critical++;
                                        }
                                        else if (CVSS2Score >= 70 && CVSS2Score < 90)
                                        {
                                            summary.unpatchedCVEBySeverity.High++;
                                        }
                                        else if (CVSS2Score >= 40 && CVSS2Score < 70)
                                        {
                                            summary.unpatchedCVEBySeverity.Medium++;
                                        }
                                        else if (CVSS2Score >= 1 && CVSS2Score < 40)
                                        {
                                            summary.unpatchedCVEBySeverity.Low++;
                                        }
                                        else
                                        {
                                            summary.unpatchedCVEBySeverity.None++;
                                        }
                                    }
                                    else if (status == "Ignored")
                                    {
                                        summary.packagesWithKnowenCVS.Ignored++;
                                    }

                                    if (CVSS4Score >= 90)
                                    {
                                        summary.severitySummary.Critical++;
                                    }
                                    else if (CVSS4Score >= 70 && CVSS4Score < 90)
                                    {
                                        summary.severitySummary.High++;
                                    }
                                    else if (CVSS4Score >= 40 && CVSS4Score < 70)
                                    {
                                        summary.severitySummary.Medium++;
                                    }
                                    else if (CVSS4Score >= 1 && CVSS4Score < 40)
                                    {
                                        summary.severitySummary.Low++;
                                    }
                                    else if (CVSS4Score > 0 && CVSS4Score < 1)
                                    {
                                        summary.severitySummary.None++;
                                    }
                                    else if (CVSS3Score >= 90)
                                    {
                                        summary.severitySummary.Critical++;
                                    }
                                    else if (CVSS3Score >= 70 && CVSS3Score < 90)
                                    {
                                        summary.severitySummary.High++;
                                    }
                                    else if (CVSS3Score >= 40 && CVSS3Score < 70)
                                    {
                                        summary.severitySummary.Medium++;
                                    }
                                    else if (CVSS3Score >= 1 && CVSS3Score < 40)
                                    {
                                        summary.severitySummary.Low++;
                                    }
                                    else if (CVSS2Score >= 90)
                                    {
                                        summary.severitySummary.Critical++;
                                    }
                                    else if (CVSS2Score >= 70 && CVSS2Score < 90)
                                    {
                                        summary.severitySummary.High++;
                                    }
                                    else if (CVSS2Score >= 40 && CVSS2Score < 70)
                                    {
                                        summary.severitySummary.Medium++;
                                    }
                                    else if (CVSS2Score >= 1 && CVSS2Score < 40)
                                    {
                                        summary.severitySummary.Low++;
                                    }
                                    else
                                    {
                                        summary.severitySummary.None++;
                                    }
                                }
                            }
                        }
                    }
                    else
                    {
                        summary.packagesWithKnowenCVS.Unknowen++;
                    }
                }
            }
            return true;
        }
    }
    catch (...)  {
        return false;
    }
    return false;
}

void ReportData::selectPackages(bool showUnpatchedOnly, int entries, int page, const QString& filter)
{
    sqliteManager->setPackagesModelQuery(reportName, showUnpatchedOnly, entries, page, filter);
}

qint64 ReportData::selectPackagesRowCount(bool showUnpatchedOnly, const QString& filter)
{
    return sqliteManager->getPackagesRowCount(reportName, showUnpatchedOnly, filter);
}

void ReportData::selectCVEs(qint64 packageID, const QString& status, const QString& vector, double startingCVSS4, double endingCVSS4, double startingCVSS3, double endingCVSS3, double startingCVSS2, double endingCVSS2, int entries, int page, const QString& filter)
{
    if (startingCVSS4 != 0 || endingCVSS4 != 0 || startingCVSS3 != 0 || endingCVSS3 != 0 || startingCVSS2 != 0 || endingCVSS2 != 0)
        sqliteManager->setCVEsModelQuery(reportName, packageID,  status, vector, startingCVSS4, endingCVSS4, startingCVSS3, endingCVSS3, startingCVSS2, endingCVSS2, entries, page, filter);
    else
        sqliteManager->setNoneCVEsModelQuery(reportName, packageID,  status, vector, entries, page, filter);
}

qint64 ReportData::selectCVEsRowCount(qint64 packageID, const QString& status, const QString& vector, double startingCVSS4, double endingCVSS4, double startingCVSS3, double endingCVSS3, double startingCVSS2, double endingCVSS2, const QString& filter)
{
    if (startingCVSS4 != 0 || endingCVSS4 != 0 || startingCVSS3 != 0 || endingCVSS3 != 0 || startingCVSS2 != 0 || endingCVSS2 != 0)
        return sqliteManager->getCVEsRowCount(reportName, packageID,  status, vector, startingCVSS4, endingCVSS4, startingCVSS3, endingCVSS3, startingCVSS2, endingCVSS2, filter);
    return sqliteManager->getNoneCVEsRowCount(reportName, packageID,  status, vector, filter);
}

void ReportData::selectNoneCVEs(qint64 packageID, const QString& status, const QString& vector, int entries, int page, const QString& filter)
{
    sqliteManager->setNoneCVEsModelQuery(reportName, packageID,  status, vector, entries, page, filter);
}

qint64 ReportData::selectNoneCVEsRowCount(qint64 packageID, const QString& status, const QString& vector, const QString& filter)
{
    return sqliteManager->getNoneCVEsRowCount(reportName, packageID,  status, vector, filter);
}

void ReportData::selectIgnoredCVEs(int entries, int page, const QString& filter)
{
    sqliteManager->setIgnoredCVEsModelQuery(reportName, entries, page, filter);
}

qint64 ReportData::selectIgnoredCVEsRowCount(const QString& filter)
{
    return sqliteManager->getIgnoredCVEsRowCount(reportName, filter);
}

QTextDocument* ReportData::GenerateHtmlReport()
{
    QTextDocument* htmlDocument = new QTextDocument(this);
    htmlDocument->setHtml(getHtmlReport());
    return htmlDocument;
}

QString ReportData::getHtmlReport()
{
    QString htmlReport;
    htmlReport.append("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN \"http://www.w3.org/TR/html4/strict.dtd\">");
    htmlReport.append("<HTML>");
    htmlReport.append(getHtmlReportHeader());
    htmlReport.append(getHtmlReportBody());
    htmlReport.append("</HTML>");

    QFile htmlReportFile{"HTMLReport.html"};
    if (htmlReportFile.open(QFile::WriteOnly)) {
        htmlReportFile.write(htmlReport.toStdString().c_str());
        htmlReportFile.flush();
        htmlReportFile.close();
    }

    return htmlReport;
}

QString ReportData::setStyleSheet()
{
    double totalUnpatchedRatio = (summary.unpatchedCVEBySeverity.Critical + summary.unpatchedCVEBySeverity.High + summary.unpatchedCVEBySeverity.Low + summary.unpatchedCVEBySeverity.Medium + summary.unpatchedCVEBySeverity.None) / 360.0f;
    double totalPackagesWithKnowenCVEsRatio = (summary.packagesWithKnowenCVS.Unpatched + summary.packagesWithKnowenCVS.Patched + summary.packagesWithKnowenCVS.Ignored) / 360.0f;
    QString htmlStyle = QString("<STYLE>");
    htmlStyle.append("body {"
                     "font-family: verdana;"
                     "backgroud-color: #101010h;"
                     "text-align: center;"
                     "} "
                     "h1{"
                     "text-align: center;"
                     "} "
                     "h2{"
                     "margin-top: 5mm;"
                     "text-align: center;"
                     "} "
                     "h3{"
                     "text-align: center;"
                     "} "
                     "p{"
                     "text-align: center;"
                     "} "
                     "div{ page-break-inside: avoid; } "
                     "table{"
                     "padding: 5px;"
                     "margin-left: auto;"
                     "margin-right: auto;"
                     "margin-bottom: 5mm;"
                     "page-break-inside:auto;"
                     "} "
                     "table .content {"
                     "border: 2px double black;"
                     "border-radius: 5px;"
                     "padding: 5px;"
                     "text-align: center;"
                     "margin-left: auto;"
                     "margin-right: auto;"
                     "page-break-inside:auto;"
                     "} "
                     "table .content tr { "
                     "page-break-inside:auto; page-break-after:auto;"
                     "} "
                     "table .content thead "
                     "{"
                     "display:table-header-group;"
                     "} "
                     "table .content tfoot { "
                     "display:table-footer-group;"
                     "} "
                     "table .content th {"
                     "font-size: 8pt;"
                     "border: 1px solid black;"
                     "text-align: center;"
                     "padding: 5px;"
                     "background-color: darkcyan;"
                     "} "
                     "table .content td {"
                     "border: 1px solid black;"
                     "font-size: 6pt;"
                     "text-align: center;"
                     "padding: 5px;"
                     "} "
                     "table .content td .chart {"
                     "text-align: center;"
                     "}"
                     ".unpatchedCVEBySeverityPieChart {"
                     "width: 200px;"
                     "height: 200px;"
                     "border-radius: 50%;"
                     "margin-right: auto;"
                     "margin-left: auto;" +
                     QString("background-image: conic-gradient("
                             "green 0deg %1deg,"
                             "steelblue %1deg %2deg,"
                             "gold %2deg %3deg,"
                             "orange %3deg %4deg,"
                             "red %4deg %5deg"
                             ");")
                         .arg(summary.unpatchedCVEBySeverity.None/totalUnpatchedRatio)
                         .arg((summary.unpatchedCVEBySeverity.None + summary.unpatchedCVEBySeverity.Low)/totalUnpatchedRatio)
                         .arg((summary.unpatchedCVEBySeverity.None + summary.unpatchedCVEBySeverity.Low + summary.unpatchedCVEBySeverity.Medium)/totalUnpatchedRatio)
                         .arg((summary.unpatchedCVEBySeverity.None + summary.unpatchedCVEBySeverity.Low + summary.unpatchedCVEBySeverity.Medium +summary.unpatchedCVEBySeverity.High)/totalUnpatchedRatio)
                         .arg((summary.unpatchedCVEBySeverity.None + summary.unpatchedCVEBySeverity.Low + summary.unpatchedCVEBySeverity.Medium +summary.unpatchedCVEBySeverity.High + summary.unpatchedCVEBySeverity.Critical)/totalUnpatchedRatio) +
                     "}"
                     ".packagesWithKnowenCVEsPieChart {"
                     "width: 200px;"
                     "height: 200px;"
                     "border-radius: 50%;"
                     "margin-right: auto;"
                     "margin-left: auto;" +
                     QString("background-image: conic-gradient("
                             "green 0deg %1deg,"
                             "red %1deg %2deg,"
                             "blue %2deg %3deg"
                             ");")
                         .arg(summary.packagesWithKnowenCVS.Patched/totalPackagesWithKnowenCVEsRatio)
                         .arg((summary.packagesWithKnowenCVS.Patched + summary.packagesWithKnowenCVS.Unpatched)/totalPackagesWithKnowenCVEsRatio)
                         .arg((summary.packagesWithKnowenCVS.Patched + summary.packagesWithKnowenCVS.Unpatched + summary.packagesWithKnowenCVS.Ignored)/totalPackagesWithKnowenCVEsRatio) +
                     "}"
                     /* basic positioning */
                     ".legend { list-style: block; }"
                     ".legend li { display: inline-block; font-size: 8pt; margin-right: 10px; }"
                     ".legend span { border: 1px solid #ccc; float: left; width: 10px; height: 10px; margin-left: 2px }"
                     ".legend nobr { margin-left: 2px; }"
                     /* your colors */
                     ".legend .unpatchedCVEBySeverityNone { background-color: green; }"
                     ".legend .unpatchedCVEBySeverityLow { background-color: steelblue; }"
                     ".legend .unpatchedCVEBySeverityMedium { background-color: gold; }"
                     ".legend .unpatchedCVEBySeverityHigh { background-color: orange; }"
                     ".legend .unpatchedCVEBySeverityCritical { background-color: red; }"
                     ".legend .packagesWithKnowenCVEsPatched { background-color: green; }"
                     ".legend .packagesWithKnowenCVEsUnpatched { background-color: red; }"
                     ".legend .packagesWithKnowenCVEsIgnored { background-color: blue; }"
                     "@media print {"
                     "@page {"
                     "size: A4;"
                     "}"
                     ".pagebreak {"
                     "page-break-after: always;"
                     "padding-top: 20mm;"
                     "}"
                     "body {"
                     "counter-reset: pageNumber;"
                     "display: table;"
                     "table-layout: fixed;"
                     "padding-top: 50px;"
                     "padding-bottom: 50px;"
                     "height: 28mm;"
                     "page-break-inside:auto;"
                     "}"
                     "div { page-break-inside: auto; }"
                     "table {"
                     "margin-left: auto;"
                     "margin-right: auto;"
                     "width: 190mm;"
                     "}"
                     "#pagelayout {"
                     "page-break-inside: always;"
                     "margin-top: 50px;"
                     "margin-bottom: 50px;"
                     "}"
                     "table .content {"
                     "page-break-inside: auto;"
                     "border: 2px double black;"
                     "border-radius: 5px;"
                     "text-align: center;"
                     "margin-left: auto;"
                     "margin-right: auto;"
                     "}"
                     "table .content tr { page-break-inside: auto; page-break-after: auto; }"
                     "table .content thead { display: table-header-group; }"
                     "table .content tfoot { display: table-footer-group; }"
                     "table .content tbody {"
                     "margin-left: auto;"
                     "margin-right: auto;"
                     "}"
                     "#header {"
                     "position: absolute;"
                     "width: 100%;"
                     "top: 0;"
                     "left: 0;"
                     "right: 0;"
                     "}"
                     "#footer {"
                     "display: none;"
                     "position: fixed;"
                     "width: 100%;"
                     "bottom: 0;"
                     "left: 0;"
                     "right: 0;"
                     "}"
                     "span.page-number::before {"
                     "counter-increment: pagenumber;"
                     "content: counter(pagenumber);"
                     "}"
                     "}"
                     "@media screen {"
                     "span.page-number::after {"
                     "content: 'All pages';"
                     "}"
                     "}"
                     );
    htmlStyle.append("</STYLE>");
    return htmlStyle;
}

QString ReportData::getHtmlReportHeader()
{
    QString htmlHeader = QString("<HEAD>"
                                 "<TITLE>%1</TITLE>"
                                 + setStyleSheet() +
                                 "</HEAD>").arg(reportName);
    return htmlHeader;
}

QString ReportData::getHtmlReportBody()
{
    QString htmlBody = QString("<BODY>");
    htmlBody.append("<DIV id='pagelayout' style='overflow-x:auto;'>");
    htmlBody.append("<TABLE>");
    htmlBody.append("<THEAD id='header'>");
    htmlBody.append(QString("<TR><TH width='30%'><IMG src='qrc:///CVE.png' align='center' width='100' height='100'/></TH><TH style='font-size: 24pt;' width='40%'><B>%1</B></TH><TH width='30%'><IMG src='qrc:///CVE.png' align='center' width='100' height='100'/></TH></TR>").arg(tr("CVECheck Report")));
    htmlBody.append("</THEAD>");
    htmlBody.append("<TBODY>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(getHtmlReportGeneralInformation());
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(getHtmlReportSummary());
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(("<div class='pagebreak'></div>"));
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(getHtmlReportPackages());
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(("<div class='pagebreak'></div>"));
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(getHtmlReportUnpatchedCriticalCVEs());
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(("<div class='pagebreak'></div>"));
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(getHtmlReportUnpatchedHighCVEs());
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(("<div class='pagebreak'></div>"));
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(getHtmlReportUnpatchedMediumCVEs());
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(("<div class='pagebreak'></div>"));
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(getHtmlReportUnpatchedLowCVEs());
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(("<div class='pagebreak'></div>"));
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(getHtmlReportUnpatchedNoneCVEs());
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(("<div class='pagebreak'></div>"));
    htmlBody.append("</TD></TR>");
    htmlBody.append("<TR><TD colspan='3'>");
    htmlBody.append(getHtmlReportIgnoredCVEs());
    htmlBody.append("</TD></TR>");
    htmlBody.append("</TBODY>");
    htmlBody.append("<TFOOT id='footer'>");
    htmlBody.append(QString("<TR align='bottom'><TD align='center' width='30%'>CONFIDENTIAL</TD><TD align='center'>%1</TD><TD align='center' width='30%'><span class='page-number'/></TD></TR>").arg(reportName));
    htmlBody.append("</TFOOT>");
    htmlBody.append("</DIV>");
    htmlBody.append("</BODY>");
    return htmlBody;
}

QString ReportData::getHtmlReportGeneralInformation()
{
    CVEReportDTO* reportDTO = static_cast<CVEReportDTO*>(fullCVEReport.get());
    QString generalInformation = QString("<H2>%1</H2>").arg(tr("General Information"));
    generalInformation.append(QString("<TABLE class='content' width='90%'>"));
    generalInformation.append(QString("<TR><TH colspan='2'>%1: %2</TH></TR>").arg(tr("Report Name")).arg(reportName));
    generalInformation.append(QString("<TR><TD width='50%'>%1: %2</TD><TD width='50%'>%3: %4</TD></TR>").arg(tr("Owner")).arg(reportDTO->getOwner()).arg(tr("Date")).arg(reportDTO->getDate().toLocalTime().toString()));
    generalInformation.append("</TABLE>");
    return generalInformation;
}

QString ReportData::getHtmlReportSummary()
{
    QString summary = QString("<H2>%1</H2>").arg(tr("Report Summary"));
    summary.append("<TABLE class='content' width='90%'>");
    summary.append(QString("<TR><TH colspan='2'>%1</TH></TR>").arg(tr("CVEs")));
    summary.append(QString("<TR><TD width='50%'>%1: %2</TD><TD width='50%'>%3: %4</TD></TR>").arg(tr("Unpatched")).arg(this->summary.packagesWithKnowenCVS.Unpatched).arg("Patched").arg(this->summary.packagesWithKnowenCVS.Patched));
    summary.append(QString("<TR><TD>%1: %2</TD><TD>%3: %4</TD></TR>").arg(tr("Unpatched Critical/High")).arg(this->summary.unpatchedCVEBySeverity.High + this->summary.unpatchedCVEBySeverity.Critical).arg("Ignored").arg(this->summary.packagesWithKnowenCVS.Ignored));
    summary.append(QString("<TR><TD><DIV class='unpatchedCVEBySeverityPieChart'/></TD><TD align='center'><DIV class='packagesWithKnowenCVEsPieChart'/></TD></TR>"));
    summary.append(QString("<TR><TD valign='middle'>"
                           "<ul class='legend'>"
                           "<li><span class='unpatchedCVEBySeverityNone'></span><nobr>None (%1)</nobr></li>"
                           "<li><span class='unpatchedCVEBySeverityLow'></span><nobr>Low (%2)</nobr></li>"
                           "<li><span class='unpatchedCVEBySeverityMedium'></span><nobr>Medium (%3)</nobr></li>"
                           "<li><span class='unpatchedCVEBySeverityHigh'></span><nobr>High (%4)</nobr></li>"
                           "<li><span class='unpatchedCVEBySeverityCritical'></span><nobr>Critical (%5)</nobr></li>"
                           "</ul>"
                           "</TD><TD valign='middle'>"
                           "<ul class='legend'>"
                           "<li><span class='packagesWithKnowenCVEsPatched'></span><nobr>Patched (%6)</nobr></li>"
                           "<li><span class='packagesWithKnowenCVEsUnpatched'></span><nobr>Unpatched (%7)</nobr></li>"
                           "<li><span class='packagesWithKnowenCVEsIgnored'></span><nobr>Ignored (%8)</nobr></li>"
                           "</ul>"
                           "</TD></TR>")
                       .arg(this->summary.unpatchedCVEBySeverity.None)
                       .arg(this->summary.unpatchedCVEBySeverity.Low)
                       .arg(this->summary.unpatchedCVEBySeverity.Medium)
                       .arg(this->summary.unpatchedCVEBySeverity.High)
                       .arg(this->summary.unpatchedCVEBySeverity.Critical)
                       .arg(this->summary.packagesWithKnowenCVS.Patched)
                       .arg(this->summary.packagesWithKnowenCVS.Unpatched)
                       .arg(this->summary.packagesWithKnowenCVS.Ignored)
                   );
    summary.append("</TABLE>");
    return summary;
}

QString ReportData::getHtmlReportPackages()
{
    QString html = QString("<H2>%1</H2>").arg(tr("Unpatched Packages"));
    html.append(QString("<TABLE class='content' width='90%'>"));
    QList<QVariantList> packages = sqliteManager->getPackagesRecords(reportName);
    html.append("<THEAD>"
                "<TR><TH colspan='11'>" +
                QString("<B>%1</B>").arg(tr("Unpatched Packages")) +
                "</TH></TR>"
                "<TR><TH>Name</TH><TH>Layer</TH><TH>Version</TH><TH>Critical</TH><TH>High</TH><TH>Medium</TH><TH>Low</TH><TH>None</TH><TH>Unpatched</TH><TH>Patched</TH><TH>Ignored</TH></TR>"
                "</THEAD>");
    html.append("<TBODY>");
    for (auto& package : packages)
    {
        html.append("<TR>");
        html.append("<TD width=150>" + package.at(1).toString() + "</TD>"); //Name
        html.append("<TD width=150>" + package.at(2).toString() + "</TD>"); //Layer
        html.append("<TD width=240>" + package.at(3).toString() + "</TD>"); //Version
        html.append(QString("<TD bgcolor='%1' width=100>" + package.at(5).toString() + "</TD>").arg(package.at(5).toInt()==0 ? "transparent" : "red")); //Critical
        html.append(QString("<TD bgcolor='%1' width=100>" + package.at(6).toString() + "</TD>").arg(package.at(6).toInt()==0 ? "transparent" : "orange")); //High
        html.append(QString("<TD bgcolor='%1' width=100>" + package.at(7).toString() + "</TD>").arg(package.at(7).toInt()==0 ? "transparent" : "gold")); //Medium
        html.append(QString("<TD bgcolor='%1' width=100>" + package.at(8).toString() + "</TD>").arg(package.at(8).toInt()==0 ? "transparent" : "steelblue")); //Low
        html.append(QString("<TD bgcolor='%1' width=100>" + package.at(9).toString() + "</TD>").arg(package.at(9).toInt()==0 ? "transparent" : "green")); //None
        html.append("<TD width=10%>" + package.at(10).toString() + "</TD>"); //Unpatched
        html.append("<TD width=10%>" + package.at(11).toString() + "</TD>"); //Patched
        html.append("<TD width=10%>" + package.at(12).toString() + "</TD>"); //Ignored
        html.append("</TR>");
    }
    html.append("</TBODY>");
    html.append("</TABLE>");
    return html;
}

QString ReportData::getHtmlReportUnpatchedCriticalCVEs()
{
    QString html = QString("<H2>%1</H2>").arg(tr("Unpatched Critical CVEs"));
    html.append(QString("<TABLE class='content' width='90%'>"));
    QList<QVariantList> cves = sqliteManager->getCVEsRecords(reportName, 0, "Unpatched", "", 9.0f, 10.0f, 9.0f, 10.0f, 9.0f, 10.0f);
    html.append("<THEAD>"
                "<TR><TH colspan='9'>" +
                QString("<B>%1</B>").arg(tr("Unpatched Critical CVEs")) +
                "</TH></TR>"
                "<TR><TH>Name</TH><TH>Layer</TH><TH>Version</TH><TH>NVDID</TH><TH>CVSS4 Score</TH><TH>CVSS3 Score</TH><TH>CVSS2 Score</TH><TH>Vector</TH><TH>VectorString</TH></TR>"
                "</THEAD>");
    html.append("<TBODY>");
    for (auto& cve : cves)
    {
        html.append("<TR>");
        html.append("<TD width=" + NameWidth + ">" + cve.at(1).toString() + "</TD>"); //Name
        html.append("<TD width=" + LayerWidth + ">" + cve.at(2).toString() + "</TD>"); //Layer
        html.append("<TD width=" + VersionWidth + ">" + cve.at(3).toString() + "</TD>"); //Version
        html.append("<TD width=" + NVDIDWidth + ">" + cve.at(6).toString() + "</TD>"); //NVDID
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(7).toString() + "</TD>"); //CVSS4 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(8).toString() + "</TD>"); //CVSS3 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(9).toString() + "</TD>"); //CVSS2 Score
        html.append("<TD width=" + VectorWidth + ">" + cve.at(10).toString() + "</TD>"); //Vector
        html.append("<TD width=" + VectorStringWidth + ">" + cve.at(11).toString() + "</TD>"); //VectorString
        html.append("</TR>");
    }
    html.append("</TBODY>");
    html.append("</TABLE>");
    return html;
}

QString ReportData::getHtmlReportUnpatchedHighCVEs()
{
    QString html = QString("<H2>%1</H2>").arg(tr("Unpatched High CVEs"));
    html.append(QString("<TABLE class='content' width='90%'>"));
    QList<QVariantList> cves = sqliteManager->getCVEsRecords(reportName, 0, "Unpatched", "", 7.0f, 8.9f, 7.0f, 8.9f, 7.0f, 8.9f);
    html.append("<THEAD>"
                "<TR><TH colspan='9'>" +
                QString("<B>%1</B>").arg(tr("Unpatched High CVEs")) +
                "</TH></TR>"
                "<TR><TH>Name</TH><TH>Layer</TH><TH>Version</TH><TH>NVDID</TH><TH>CVSS4 Score</TH><TH>CVSS3 Score</TH><TH>CVSS2 Score</TH><TH>Vector</TH><TH>VectorString</TH></TR>"
                "</THEAD>");
    html.append("<TBODY>");
    for (auto& cve : cves)
    {
        html.append("<TR>");
        html.append("<TD width=" + NameWidth + ">" + cve.at(1).toString() + "</TD>"); //Name
        html.append("<TD width=" + LayerWidth + ">" + cve.at(2).toString() + "</TD>"); //Layer
        html.append("<TD width=" + VersionWidth + ">" + cve.at(3).toString() + "</TD>"); //Version
        html.append("<TD width=" + NVDIDWidth + ">" + cve.at(6).toString() + "</TD>"); //NVDID
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(7).toString() + "</TD>"); //CVSS4 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(8).toString() + "</TD>"); //CVSS3 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(9).toString() + "</TD>"); //CVSS2 Score
        html.append("<TD width=" + VectorWidth + ">" + cve.at(10).toString() + "</TD>"); //Vector
        html.append("<TD width=" + VectorStringWidth + ">" + cve.at(11).toString() + "</TD>"); //VectorString
        html.append("</TR>");
    }
    html.append("</TBODY>");
    html.append("</TABLE>");
    return html;
}

QString ReportData::getHtmlReportUnpatchedMediumCVEs()
{
    QString html = QString("<H2>%1</H2>").arg(tr("Unpatched Medium CVEs"));
    html.append(QString("<TABLE class='content' width='90%'>"));
    QList<QVariantList> cves = sqliteManager->getCVEsRecords(reportName, 0, "Unpatched", "", 4.0f, 6.9f, 4.0f, 6.9f, 4.0f, 6.9f);
    html.append("<THEAD>"
                "<TR><TH colspan='9'>" +
                QString("<B>%1</B>").arg(tr("Unpatched Medium CVEs")) +
                "</TH></TR>"
                "<TR><TH>Name</TH><TH>Layer</TH><TH>Version</TH><TH>NVDID</TH><TH>CVSS4 Score</TH><TH>CVSS3 Score</TH><TH>CVSS2 Score</TH><TH>Vector</TH><TH>VectorString</TH></TR>"
                "</THEAD>");
    html.append("<TBODY>");
    for (auto& cve : cves)
    {
        html.append("<TR>");
        html.append("<TD width=" + NameWidth + ">" + cve.at(1).toString() + "</TD>"); //Name
        html.append("<TD width=" + LayerWidth + ">" + cve.at(2).toString() + "</TD>"); //Layer
        html.append("<TD width=" + VersionWidth + ">" + cve.at(3).toString() + "</TD>"); //Version
        html.append("<TD width=" + NVDIDWidth + ">" + cve.at(6).toString() + "</TD>"); //NVDID
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(7).toString() + "</TD>"); //CVSS4 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(8).toString() + "</TD>"); //CVSS3 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(9).toString() + "</TD>"); //CVSS2 Score
        html.append("<TD width=" + VectorWidth + ">" + cve.at(10).toString() + "</TD>"); //Vector
        html.append("<TD width=" + VectorStringWidth + ">" + cve.at(11).toString() + "</TD>"); //VectorString
        html.append("</TR>");
    }
    html.append("</TBODY>");
    html.append("</TABLE>");
    return html;
}

QString ReportData::getHtmlReportUnpatchedLowCVEs()
{
    QString html = QString("<H2>%1</H2>").arg(tr("Unpatched Low CVEs"));
    html.append(QString("<TABLE class='content' width='90%'>"));
    QList<QVariantList> cves = sqliteManager->getCVEsRecords(reportName, 0, "Unpatched", "", 0.1f, 3.9f, 0.1f, 3.9f, 0.1f, 3.9f);
    html.append("<THEAD>"
                "<TR><TH colspan='9'>" +
                QString("<B>%1</B>").arg(tr("Unpatched Low CVEs")) +
                "</TH></TR>"
                "<TR><TH>Name</TH><TH>Layer</TH><TH>Version</TH><TH>NVDID</TH><TH>CVSS4 Score</TH><TH>CVSS3 Score</TH><TH>CVSS2 Score</TH><TH>Vector</TH><TH>VectorString</TH></TR>"
                "</THEAD>");
    html.append("<TBODY>");
    for (auto& cve : cves)
    {
        html.append("<TR>");
        html.append("<TD width=" + NameWidth + ">" + cve.at(1).toString() + "</TD>"); //Name
        html.append("<TD width=" + LayerWidth + ">" + cve.at(2).toString() + "</TD>"); //Layer
        html.append("<TD width=" + VersionWidth + ">" + cve.at(3).toString() + "</TD>"); //Version
        html.append("<TD width=" + NVDIDWidth + ">" + cve.at(6).toString() + "</TD>"); //NVDID
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(7).toString() + "</TD>"); //CVSS4 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(8).toString() + "</TD>"); //CVSS3 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(9).toString() + "</TD>"); //CVSS2 Score
        html.append("<TD width=" + VectorWidth + ">" + cve.at(10).toString() + "</TD>"); //Vector
        html.append("<TD width=" + VectorStringWidth + ">" + cve.at(11).toString() + "</TD>"); //VectorString
        html.append("</TR>");
    }
    html.append("</TBODY>");
    html.append("</TABLE>");
    return html;
}

QString ReportData::getHtmlReportUnpatchedNoneCVEs()
{
    QString html = QString("<H2>%1</H2>").arg(tr("Unpatched None CVEs"));
    html.append(QString("<TABLE class='content' width='90%'>"));
    QList<QVariantList> cves = sqliteManager->getNoneCVEsRecords(reportName, 0, "Unpatched", "");
    html.append("<THEAD>"
                "<TR><TH colspan='9'>" +
                QString("<B>%1</B>").arg(tr("Unpatched None CVEs")) +
                "</TH></TR>"
                "<TR><TH>Name</TH><TH>Layer</TH><TH>Version</TH><TH>NVDID</TH><TH>CVSS4 Score</TH><TH>CVSS3 Score</TH><TH>CVSS2 Score</TH><TH>Vector</TH><TH>VectorString</TH></TR>"
                "</THEAD>");
    html.append("<TBODY>");
    for (auto& cve : cves)
    {
        html.append("<TR>");
        html.append("<TD width=" + NameWidth + ">" + cve.at(1).toString() + "</TD>"); //Name
        html.append("<TD width=" + LayerWidth + ">" + cve.at(2).toString() + "</TD>"); //Layer
        html.append("<TD width=" + VersionWidth + ">" + cve.at(3).toString() + "</TD>"); //Version
        html.append("<TD width=" + NVDIDWidth + ">" + cve.at(6).toString() + "</TD>"); //NVDID
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(7).toString() + "</TD>"); //CVSS4 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(8).toString() + "</TD>"); //CVSS3 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(9).toString() + "</TD>"); //CVSS2 Score
        html.append("<TD width=" + VectorWidth + ">" + cve.at(10).toString() + "</TD>"); //Vector
        html.append("<TD width=" + VectorStringWidth + ">" + cve.at(11).toString() + "</TD>"); //VectorString
        html.append("</TR>");
    }
    html.append("</TBODY>");
    html.append("</TABLE>");
    return html;
}

QString ReportData::getHtmlReportIgnoredCVEs()
{
    QString html = QString("<H2>%1</H2>").arg(tr("Ignored CVEs"));
    html.append(QString("<TABLE class='content' width='90%'>"));
    QList<QVariantList> cves = sqliteManager->getIgnoredCVEsRecords(reportName);
    html.append("<THEAD>"
                "<TR><TH colspan='9'>" +
                QString("<B>%1</B>").arg(tr("Ignored CVEs")) +
                "</TH></TR>"
                "<TR><TH>Name</TH><TH>Layer</TH><TH>Version</TH><TH>NVDID</TH><TH>CVSS4 Score</TH><TH>CVSS3 Score</TH><TH>CVSS2 Score</TH><TH>Vector</TH><TH>VectorString</TH></TR>"
                "</THEAD>");
    html.append("<TBODY>");
    for (auto& cve : cves)
    {
        html.append("<TR>");
        html.append("<TD width=" + NameWidth + ">" + cve.at(1).toString() + "</TD>"); //Name
        html.append("<TD width=" + LayerWidth + ">" + cve.at(2).toString() + "</TD>"); //Layer
        html.append("<TD width=" + VersionWidth + ">" + cve.at(3).toString() + "</TD>"); //Version
        html.append("<TD width=" + NVDIDWidth + ">" + cve.at(6).toString() + "</TD>"); //NVDID
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(7).toString() + "</TD>"); //CVSS4 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(8).toString() + "</TD>"); //CVSS3 Score
        html.append("<TD width=" + CVSSScoreWidth + ">" + cve.at(9).toString() + "</TD>"); //CVSS2 Score
        html.append("<TD width=" + VectorWidth + ">" + cve.at(10).toString() + "</TD>"); //Vector
        html.append("<TD width=" + VectorStringWidth +">" + cve.at(11).toString() + "</TD>"); //VectorString
        html.append("</TR>");
    }
    html.append("</TBODY>");
    html.append("</TABLE>");
    return html;
}

using VectorStringIndexMap = QHash<QString, QString>;
using VectorStringValueMap = QHash<QPair<QString, QString>, QString>;

VectorStringIndexMap vectorString20IndexMap =
    {
    {"AV", "Access Vector (AV)"},
    {"AC", "Access Complexity (AC)"},
    {"Au", "Authentication (Au)"},
    {"C", "Confidentiality Impact (C)"},
    {"I", "Integrity Impact (I)"},
    {"A", "Availability Impact (A)"},
    {"E", "Exploitability (E)"},
    {"RL", "Remediation Level (RL)"},
    {"RC", "Report Confidence (RC)"},
    {"CDP", "Collateral Damage Potential (CDP)"},
    {"TD", "Target Distribution (TD)"},
    {"CR", "Confidentiality Requirement (CR)"},
    {"IR", "Integrity Requirement (IR)"},
    {"AR", "Availability Requirement (AR)"},
    };

VectorStringValueMap vectorString20ValueMap =
    {
    {{"AV", "L"}, "Local"},
    {{"AV", "A"}, "Adjiacent Network"},
    {{"AV", "N"}, "Network"},
    {{"AC", "H"}, "High"},
    {{"AC", "M"}, "Medium"},
    {{"AC", "L"}, "Low"},
    {{"Au", "M"}, "Multiply"},
    {{"Au", "S"}, "Single"},
    {{"Au", "N"}, "None"},
    {{"C", "N"}, "None"},
    {{"C", "P"}, "Partial"},
    {{"C", "C"}, "Complete"},
    {{"I", "N"}, "None"},
    {{"I", "P"}, "Partial"},
    {{"I", "C"}, "Complete"},
    {{"A", "N"}, "None"},
    {{"A", "P"}, "Partial"},
    {{"A", "C"}, "Complete"},
    {{"E", "U"}, "Unproven"},
    {{"E", "POC"}, "Proof-of-concept"},
    {{"E", "F"}, "Functional"},
    {{"E", "H"}, "High"},
    {{"E", "ND"}, "Not Defined"},
    {{"RL", "OF"}, "Official Fix"},
    {{"RL", "TF"}, "Temporary Fix"},
    {{"RL", "W"}, "Workaround"},
    {{"RL", "U"}, "Unavailable"},
    {{"RL", "ND"}, "Not Defined"},
    {{"RC", "UC"}, "Unconfirmed"},
    {{"RC", "UR"}, "Uncorroborated"},
    {{"RC", "C"}, "Confirmed"},
    {{"RC", "ND"}, "Not Defined"},
    {{"CDP", "N"}, "None"},
    {{"CDP", "L"}, "Low"},
    {{"CDP", "LM"}, "Low-Medium"},
    {{"CDP", "MH"}, "Medium-High"},
    {{"CDP", "H"}, "High"},
    {{"CDP", "ND"}, "Not Defined"},
    {{"TD", "N"}, "None"},
    {{"TD", "L"}, "Low"},
    {{"TD", "M"}, "Medium"},
    {{"TD", "H"}, "High"},
    {{"TD", "ND"}, "Not Defined"},
    {{"CR", "L"}, "Low"},
    {{"CR", "M"}, "Medium"},
    {{"CR", "H"}, "High"},
    {{"CR", "ND"}, "Not Defined"},
    {{"IR", "L"}, "Low"},
    {{"IR", "M"}, "Medium"},
    {{"IR", "H"}, "High"},
    {{"IR", "ND"}, "Not Defined"},
    {{"AR", "L"}, "Low"},
    {{"AR", "M"}, "Medium"},
    {{"AR", "H"}, "High"},
    {{"AR", "ND"}, "Not Defined"}
    };

VectorStringIndexMap vectorString30IndexMap =
    {
    {"AV", "Attack Vector (AV)"},
    {"AC", "Attack Complexity (AC)"},
    {"PR", "Privileges Required (PR)"},
    {"UI", "User Interaction (UI)"},
    {"S", "Scope (S)"},
    {"C", "Confidentiality Impact (C)"},
    {"I", "Integrity Impact (I)"},
    {"A", "Availability Impact (A)"},
    {"E", "Exploit Code Maturity (E)"},
    {"RL", "Remediation Level (RL)"},
    {"RC", "Report Confidence (RC)"},
    {"CR", "Confidentiality Requirement (CR)"},
    {"IR", "Integrity Requirement (IR)"},
    {"AR", "Availability Requirement (AR)"},
    {"MAV", "Modified Attack Vector (MAV)"},
    {"MAC", "Modified Attack Complexity (MAC)"},
    {"MPR", "Modified Privileges Required (MPR)"},
    {"MUI", "Modified User Interaction (MUI)"},
    {"MS", "Modified Scope (MS)"},
    {"MC", "Modified Confidentiality Impact (MC)"},
    {"MI", "Modified Integrity Impact (MI)"},
    {"MA", "Modified Availability Impact (MA)"}
    };

VectorStringValueMap vectorString30ValueMap =
    {
    {{"AV", "L"}, "Local"},
    {{"AV", "A"}, "Adjiacent Network"},
    {{"AV", "N"}, "Network"},
    {{"AV", "P"}, "Physical"},
    {{"AC", "H"}, "High"},
    {{"AC", "L"}, "Low"},
    {{"PR", "N"}, "None"},
    {{"PR", "L"}, "Low"},
    {{"PR", "H"}, "High"},
    {{"UI", "N"}, "None"},
    {{"UI", "R"}, "Required"},
    {{"S", "U"}, "Unchanged"},
    {{"S", "C"}, "Changed"},
    {{"C", "N"}, "None"},
    {{"C", "L"}, "Low"},
    {{"C", "H"}, "High"},
    {{"I", "N"}, "None"},
    {{"I", "L"}, "Low"},
    {{"I", "H"}, "High"},
    {{"A", "N"}, "None"},
    {{"A", "L"}, "Low"},
    {{"A", "H"}, "High"},
    {{"E", "X"}, "Unproven"},
    {{"E", "P"}, "Proof-of-concept"},
    {{"E", "F"}, "Functional"},
    {{"E", "H"}, "High"},
    {{"E", "X"}, "Not Defined"},
    {{"RL", "O"}, "Official Fix"},
    {{"RL", "T"}, "Temporary Fix"},
    {{"RL", "W"}, "Workaround"},
    {{"RL", "U"}, "Unavailable"},
    {{"RL", "X"}, "Not Defined"},
    {{"RC", "U"}, "Unknown"},
    {{"RC", "R"}, "Reasonable"},
    {{"RC", "C"}, "Confirmed"},
    {{"RC", "X"}, "Not Defined"},
    {{"CR", "L"}, "Low"},
    {{"CR", "M"}, "Medium"},
    {{"CR", "H"}, "High"},
    {{"CR", "X"}, "Not Defined"},
    {{"IR", "L"}, "Low"},
    {{"IR", "M"}, "Medium"},
    {{"IR", "H"}, "High"},
    {{"IR", "X"}, "Not Defined"},
    {{"AR", "L"}, "Low"},
    {{"AR", "M"}, "Medium"},
    {{"AR", "H"}, "High"},
    {{"AR", "X"}, "Not Defined"},
    {{"MAV", "L"}, "Local"},
    {{"MAV", "A"}, "Adjiacent Network"},
    {{"MAV", "N"}, "Network"},
    {{"MAV", "P"}, "Physical"},
    {{"MAC", "H"}, "High"},
    {{"MAC", "L"}, "Low"},
    {{"MPR", "N"}, "None"},
    {{"MPR", "L"}, "Low"},
    {{"MPR", "H"}, "High"},
    {{"MUI", "N"}, "None"},
    {{"MUI", "R"}, "Required"},
    {{"MS", "U"}, "Unchanged"},
    {{"MS", "C"}, "Changed"},
    {{"MC", "N"}, "None"},
    {{"MC", "L"}, "Low"},
    {{"MC", "H"}, "High"},
    {{"MI", "N"}, "None"},
    {{"MI", "L"}, "Low"},
    {{"MI", "H"}, "High"},
    {{"MA", "N"}, "None"},
    {{"MA", "L"}, "Low"},
    {{"MA", "H"}, "High"}
    };

VectorStringIndexMap vectorString31IndexMap =
{
    {"AV", "Attack Vector (AV)"},
    {"AC", "Attack Complexity (AC)"},
    {"PR", "Privileges Required (PR)"},
    {"UI", "User Interaction (UI)"},
    {"S", "Scope (S)"},
    {"C", "Confidentiality Impact (C)"},
    {"I", "Integrity Impact (I)"},
    {"A", "Availability Impact (A)"},
    {"E", "Exploit Code Maturity (E)"},
    {"RL", "Remediation Level (RL)"},
    {"RC", "Report Confidence (RC)"},
    {"CR", "Confidentiality Requirement (CR)"},
    {"IR", "Integrity Requirement (IR)"},
    {"AR", "Availability Requirement (AR)"},
    {"MAV", "Modified Attack Vector (MAV)"},
    {"MAC", "Modified Attack Complexity (MAC)"},
    {"MPR", "Modified Privileges Required (MPR)"},
    {"MUI", "Modified User Interaction (MUI)"},
    {"MS", "Modified Scope (MS)"},
    {"MC", "Modified Confidentiality Impact (MC)"},
    {"MI", "Modified Integrity Impact (MI)"},
    {"MA", "Modified Availability Impact (MA)"}
};

VectorStringValueMap vectorString31ValueMap =
{
    {{"AV", "L"}, "Local"},
    {{"AV", "A"}, "Adjiacent Network"},
    {{"AV", "N"}, "Network"},
    {{"AV", "P"}, "Physical"},
    {{"AC", "H"}, "High"},
    {{"AC", "L"}, "Low"},
    {{"PR", "N"}, "None"},
    {{"PR", "L"}, "Low"},
    {{"PR", "H"}, "High"},
    {{"UI", "N"}, "None"},
    {{"UI", "R"}, "Required"},
    {{"S", "U"}, "Unchanged"},
    {{"S", "C"}, "Changed"},
    {{"C", "N"}, "None"},
    {{"C", "L"}, "Low"},
    {{"C", "H"}, "High"},
    {{"I", "N"}, "None"},
    {{"I", "L"}, "Low"},
    {{"I", "H"}, "High"},
    {{"A", "N"}, "None"},
    {{"A", "L"}, "Low"},
    {{"A", "H"}, "High"},
    {{"E", "U"}, "Unproven"},
    {{"E", "P"}, "Proof-of-concept"},
    {{"E", "F"}, "Functional"},
    {{"E", "H"}, "High"},
    {{"E", "X"}, "Not Defined"},
    {{"RL", "O"}, "Official Fix"},
    {{"RL", "T"}, "Temporary Fix"},
    {{"RL", "W"}, "Workaround"},
    {{"RL", "U"}, "Unavailable"},
    {{"RL", "X"}, "Not Defined"},
    {{"RC", "U"}, "Unknown"},
    {{"RC", "R"}, "Reasonable"},
    {{"RC", "C"}, "Confirmed"},
    {{"RC", "X"}, "Not Defined"},
    {{"CR", "L"}, "Low"},
    {{"CR", "M"}, "Medium"},
    {{"CR", "H"}, "High"},
    {{"CR", "X"}, "Not Defined"},
    {{"IR", "L"}, "Low"},
    {{"IR", "M"}, "Medium"},
    {{"IR", "H"}, "High"},
    {{"IR", "X"}, "Not Defined"},
    {{"AR", "L"}, "Low"},
    {{"AR", "M"}, "Medium"},
    {{"AR", "H"}, "High"},
    {{"AR", "X"}, "Not Defined"},
    {{"MAV", "L"}, "Local"},
    {{"MAV", "A"}, "Adjiacent Network"},
    {{"MAV", "N"}, "Network"},
    {{"MAV", "P"}, "Physical"},
    {{"MAC", "H"}, "High"},
    {{"MAC", "L"}, "Low"},
    {{"MPR", "N"}, "None"},
    {{"MPR", "L"}, "Low"},
    {{"MPR", "H"}, "High"},
    {{"MUI", "N"}, "None"},
    {{"MUI", "R"}, "Required"},
    {{"MS", "U"}, "Unchanged"},
    {{"MS", "C"}, "Changed"},
    {{"MC", "N"}, "None"},
    {{"MC", "L"}, "Low"},
    {{"MC", "H"}, "High"},
    {{"MI", "N"}, "None"},
    {{"MI", "L"}, "Low"},
    {{"MI", "H"}, "High"},
    {{"MA", "N"}, "None"},
    {{"MA", "L"}, "Low"},
    {{"MA", "H"}, "High"}
};

VectorStringIndexMap vectorString40IndexMap =
{
    {"AV", "Attack Vector (AV)"},
    {"AC", "Attack Complexity (AC)"},
    {"AT", "Attack Requirements (AT)"},
    {"PR", "Privileges Required (PR)"},
    {"UI", "User Interaction (UI)"},
    {"VC", "Confidentiality Impact to the Vulnerable System (VC)"},
    {"SC", "Confidentiality Impact to the Subsequent System (SC)"},
    {"VI", "Integrity Impact to the Vulnerable System (VI)"},
    {"SI", "Integrity Impact to the Subsequent System (SI)"},
    {"VA", "Availability Impact to the Vulnerable System (VA)"},
    {"SA", "Availability Impact to the Subsequent System (SA)"},
    {"E", "Exploit Maturity (E)"},
    {"CR", "Confidentiality Requirement (CR)"},
    {"IR", "Integrity Requirement (IR)"},
    {"AR", "Availability Requirement (AR)"},
    {"MAV", "Modified Attack Vector (MAV)"},
    {"MAC", "Modified Attack Complexity (MAC)"},
    {"MAT", "Modified Attack Requirements (MAT)"},
    {"MPR", "Modified Privileges Required (MPR)"},
    {"MUI", "Modified User Interaction (MUI)"},
    {"MVC", "Modified Vulnerable System Confidentiality (MVC)"},
    {"MVI", "Modified Vulnerable System Integrity (MVI)"},
    {"MVA", "Modified Vulnerable System Availability (MVA)"},
    {"MSC", "Modified Subsequent System Confidentiality (MSC)"},
    {"MSI", "Modified Subsequent System Integrity (MSI)"},
    {"MSA", "Modified Subsequent System Availability (MSA)"},
    {"S", "Safety (S)"},
    {"AU", "Automatable (AU)"},
    {"U", "Provider Urgency (U)"},
    {"R", "Recovery (R)"},
    {"V", "Value Density (V)"},
    {"RE", "Vulnerability Response Effort (RE)"}
};

VectorStringValueMap vectorString40ValueMap =
{
    {{"AV", "L"}, "Local"},
    {{"AV", "A"}, "Adjiacent Network"},
    {{"AV", "N"}, "Network"},
    {{"AV", "P"}, "Physical"},
    {{"AC", "H"}, "High"},
    {{"AC", "L"}, "Low"},
    {{"AT", "N"}, "None"},
    {{"AT", "P"}, "Present"},
    {{"PR", "N"}, "None"},
    {{"PR", "L"}, "Low"},
    {{"PR", "H"}, "High"},
    {{"UI", "N"}, "None"},
    {{"UI", "P"}, "Passive"},
    {{"UI", "A"}, "Active"},
    {{"VC", "N"}, "None"},
    {{"VC", "L"}, "Low"},
    {{"VC", "H"}, "High"},
    {{"SC", "N"}, "None"},
    {{"SC", "L"}, "Low"},
    {{"SC", "H"}, "High"},
    {{"VI", "N"}, "None"},
    {{"VI", "L"}, "Low"},
    {{"VI", "H"}, "High"},
    {{"SI", "N"}, "None"},
    {{"SI", "L"}, "Low"},
    {{"SI", "H"}, "High"},
    {{"VA", "N"}, "None"},
    {{"VA", "L"}, "Low"},
    {{"VA", "H"}, "High"},
    {{"SA", "N"}, "None"},
    {{"SA", "L"}, "Low"},
    {{"SA", "H"}, "High"},
    {{"E", "X"}, "Not Defined"},
    {{"E", "A"}, "Attacked"},
    {{"E", "P"}, "Proof-of-concept"},
    {{"E", "U"}, "Unreported"},
    {{"CR", "L"}, "Low"},
    {{"CR", "M"}, "Medium"},
    {{"CR", "H"}, "High"},
    {{"CR", "X"}, "Not Defined"},
    {{"IR", "L"}, "Low"},
    {{"IR", "M"}, "Medium"},
    {{"IR", "H"}, "High"},
    {{"IR", "X"}, "Not Defined"},
    {{"AR", "L"}, "Low"},
    {{"AR", "M"}, "Medium"},
    {{"AR", "H"}, "High"},
    {{"AR", "X"}, "Not Defined"},
    {{"MAV", "L"}, "Local"},
    {{"MAV", "A"}, "Adjiacent Network"},
    {{"MAV", "N"}, "Network"},
    {{"MAV", "P"}, "Physical"},
    {{"MAV", "X"}, "Not Defined"},
    {{"MAC", "H"}, "High"},
    {{"MAC", "L"}, "Low"},
    {{"MAC", "X"}, "Not Defined"},
    {{"MAT", "N"}, "None"},
    {{"MAT", "P"}, "Present"},
    {{"MAT", "X"}, "Not Defined"},
    {{"MPR", "N"}, "None"},
    {{"MPR", "L"}, "Low"},
    {{"MPR", "H"}, "High"},
    {{"MPR", "X"}, "Not Defined"},
    {{"MUI", "N"}, "None"},
    {{"MUI", "P"}, "Passive"},
    {{"MUI", "A"}, "Active"},
    {{"MUI", "X"}, "Not Defined"},
    {{"MVC", "N"}, "None"},
    {{"MVC", "L"}, "Low"},
    {{"MVC", "H"}, "High"},
    {{"MVC", "X"}, "Not Defined"},
    {{"MVI", "N"}, "None"},
    {{"MVI", "L"}, "Low"},
    {{"MVI", "H"}, "High"},
    {{"MVI", "X"}, "Not Defined"},
    {{"MVA", "N"}, "None"},
    {{"MVA", "L"}, "Low"},
    {{"MVA", "H"}, "High"},
    {{"MVA", "X"}, "Not Defined"},
    {{"MSC", "N"}, "None"},
    {{"MSC", "L"}, "Low"},
    {{"MSC", "H"}, "High"},
    {{"MSC", "X"}, "Not Defined"},
    {{"MSI", "N"}, "None"},
    {{"MSI", "L"}, "Low"},
    {{"MSI", "H"}, "High"},
    {{"MSI", "X"}, "Not Defined"},
    {{"MSA", "N"}, "None"},
    {{"MSA", "L"}, "Low"},
    {{"MSA", "H"}, "High"},
    {{"MSA", "X"}, "Not Defined"},
    {{"S", "X"}, "Not Defined"},
    {{"S", "P"}, "Present"},
    {{"S", "N"}, "Negligible"},
    {{"AU", "X"}, "Not Defined"},
    {{"AU", "N"}, "No"},
    {{"AU", "Y"}, "Yes"},
    {{"U", "X"}, "Not Defined"},
    {{"U", "R"}, "Red"},
    {{"U", "A"}, "Amber"},
    {{"U", "G"}, "Green"},
    {{"U", "C"}, "Clear"},
    {{"R", "X"}, "Not Defined"},
    {{"R", "A"}, "Automatic"},
    {{"R", "U"}, "User"},
    {{"R", "I"}, "Irrecoverable"},
    {{"V", "X"}, "Not Defined"},
    {{"V", "D"}, "Diffuse"},
    {{"V", "C"}, "Concentrated"},
    {{"RE", "X"}, "Not Defined"},
    {{"RE", "L"}, "Low"},
    {{"RE", "M"}, "Moderate"},
    {{"RE", "H"}, "High"}
};

QString ReportData::decodeVectorString(const QString& vectorString) {
    auto decodeIndex = [](const VectorStringIndexMap& vectorStringMap, const QString& index1)
    {
        return vectorStringMap.value(index1);
    };

    auto decodeValue = [](const VectorStringValueMap& vectorStringMap, const QString& index1, const QString& index2)
    {
        return vectorStringMap.value({index1, index2});
    };

    QString description{ QString("<B>%1</B><BR><BR>").arg(vectorString) };

    if (vectorString.startsWith("CVSS:4.0")) {
        QStringList vectorList = vectorString.mid(9).split('/');
        for (auto it = vectorList.cbegin(); it != vectorList.cend(); ++it) {
            QStringList indexes = it->split(":");
            description.append(QString("%1: %2<BR>").arg(decodeIndex(vectorString40IndexMap, indexes.at(0)), decodeValue(vectorString40ValueMap, indexes.at(0), indexes.at(1))));
        }
    } else if (vectorString.startsWith("CVSS:3.1")) {
        QStringList vectorList = vectorString.mid(9).split('/');
        for (auto it = vectorList.cbegin(); it != vectorList.cend(); ++it) {
            QStringList indexes = it->split(":");
            description.append(QString("%1: %2<BR>").arg(decodeIndex(vectorString31IndexMap, indexes.at(0)), decodeValue(vectorString31ValueMap, indexes.at(0), indexes.at(1))));
        }
    } else if (vectorString.startsWith("CVSS:3.0")) {
        QStringList vectorList = vectorString.mid(9).split('/');
        for (auto it = vectorList.cbegin(); it != vectorList.cend(); ++it) {
            QStringList indexes = it->split(":");
            description.append(QString("%1: %2<BR>").arg(decodeIndex(vectorString30IndexMap, indexes.at(0)), decodeValue(vectorString30ValueMap, indexes.at(0), indexes.at(1))));
        }
    } else if (!vectorString.isEmpty()) {
        QStringList vectorList = vectorString.split('/');
        for (auto it = vectorList.cbegin(); it != vectorList.cend(); ++it) {
            QStringList indexes = it->split(":");
            description.append(QString("%1: %2<BR>").arg(decodeIndex(vectorString20IndexMap, indexes.at(0)), decodeValue(vectorString20ValueMap, indexes.at(0), indexes.at(1))));
        }
    }
    return description;
}