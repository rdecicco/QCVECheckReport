/*!
   QCVECheckReport project

   @file: optionsmanager.cpp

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

#include "optionsmanager.h"
#include <QApplication>
#include <QDir>
#include <QSettings>
#include <QFileInfo>

const QString Options{"/Options"};
const QString NVDRepoURL{"/NVDRepoURL"};
const QString CVERepoURL{"/CVERepoURL"};

const QString DefaultNVDRepoURL{"https://nvd.nist.gov/vuln/detail/"};
const QString DefaultCVERepoURL{"https://www.cve.org/CVERecord?id="};

OptionsParameters OptionsManager::getOptionsParameters() {
    return m_parameters;
}

void OptionsManager::setOptionsParameters(const OptionsParameters& parameters){
    m_parameters = parameters;
}

bool OptionsManager::loadOptions() {
    QString settingsFile = QApplication::applicationDirPath() + QDir::separator() + "settings.ini";
    if (!QFileInfo::exists(settingsFile)) {
        m_parameters.nvdRootURL = DefaultNVDRepoURL;
        m_parameters.cveRootURL = DefaultCVERepoURL;
        saveOptions();
    }
    QSettings settings(settingsFile, QSettings::IniFormat);
    m_parameters.nvdRootURL = settings.value(Options + NVDRepoURL).toString();
    m_parameters.cveRootURL = settings.value(Options + CVERepoURL).toString();
    return true;
}

bool OptionsManager::saveOptions() {
    QString settingsFile = QApplication::applicationDirPath() + QDir::separator() + "settings.ini";
    QSettings settings(settingsFile, QSettings::IniFormat);
    settings.beginGroup(Options);
    settings.setValue(NVDRepoURL, m_parameters.nvdRootURL);
    settings.setValue(CVERepoURL, m_parameters.cveRootURL);
    settings.endGroup();
    settings.sync();
    return true;
}

